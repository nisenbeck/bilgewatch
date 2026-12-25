package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	osRelease = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n"
	dpkg      = "Package: openssl\nStatus: install ok installed\nVersion: 3.5.1\n\n"
)

func packed(v any) []byte {
	b, ok := v.([]byte)
	if !ok {
		b, _ = json.Marshal(v)
	}
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	z.Write(b)
	z.Close()
	return out.Bytes()
}

func testReport(status string) agentReport {
	return agentReport{Hostname: "web1", Kernel: "6.12.1", Version: "1", Files: map[string][]byte{"etc/os-release": []byte(osRelease), "etc/debian_version": []byte("13.1\n"), "var/lib/dpkg/status": []byte(status)}}
}

func goodList(status string) []byte { return packed(testReport(status)) }

var idA, idB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

func dockerReport(images ...imageTarget) agentReport {
	r := testReport(dpkg)
	r.Docker, r.Inventory = true, &inventory{Images: images, Dangling: 2, DanglingSize: 1000}
	r.Inventory.Containers = []containerTarget{{Name: "web", Hash: "h1", ImageName: images[0].Name, Running: true, Project: "shop", Service: "web", Workdir: "/srv/shop"}}
	return r
}

func testImage(id string) imageReport {
	r := imageReport{ImageID: id, List: json.RawMessage(`{"bomFormat":"CycloneDX"}`)}
	r.Meta.DiffIDs = []string{idA}
	return r
}

type agentTest struct {
	*testing.T
	a      *App
	h, in  http.Handler
	ingest *ingest
}

func hostsApp(t *testing.T) *agentTest {
	a, h := testApp(t)
	d := a.cfg.DataDir
	a.cfg.AgentURL, a.cfg.AgentIn, a.cfg.AgentAuth, a.cfg.HostLabel, a.cfg.BackupDir = "https://agents.example.org", d+"/in", d+"/auth", "docker-host", "off"
	os.Mkdir(a.cfg.AgentIn, 0o700)
	os.Mkdir(a.cfg.AgentAuth, 0o700)
	g := newIngest(a.cfg.AgentIn, a.cfg.AgentAuth)
	return &agentTest{t, a, h, g.routes(), g}
}

func (x *agentTest) send(path string, list []byte, code int, hdr ...string) {
	x.Helper()
	r := httptest.NewRequest("POST", "http://agents.example.org"+path, bytes.NewReader(list))
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	x.in.ServeHTTP(w, r)
	if w.Code != code {
		x.Fatalf("%s %v: %d %s, want %d", path, hdr, w.Code, w.Body, code)
	}
	x.a.readSpool(x.a.cfg.AgentIn, false)
}

func (x *agentTest) admin(method, path, body string, code int) string {
	x.Helper()
	w := call(x.h, method, path, body)
	if w.Code != code {
		x.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return w.Body.String()
}

func (x *agentTest) code() string {
	x.Helper()
	m := regexp.MustCompile(`echo ([A-Z0-9]{26}) \| sudo ./bilgewatch-agent install https://agents.example.org"`).FindStringSubmatch(x.admin("POST", "/api/hosts/codes", "", 200))
	if m == nil {
		x.Fatal("no code")
	}
	return m[1]
}

func (x *agentTest) enroll(token, ip, name string) {
	x.Helper()
	rep := testReport(dpkg)
	rep.Hostname = name
	x.send("/v1/enroll", packed(rep), 200, "Authorization", "Bearer "+token, "X-Enroll-Code", x.code(), "X-Real-IP", ip)
}

func (x *agentTest) count(q string, args ...any) (n int) {
	x.Helper()
	if err := x.a.db.QueryRow(q, args...).Scan(&n); err != nil {
		x.Fatal(q, err)
	}
	return n
}

var tokenA, tokenB = strings.Repeat("a1", 32), strings.Repeat("b2", 32)

func TestHostLife(t *testing.T) {
	x := hostsApp(t)
	auth := []string{"Authorization", "Bearer " + tokenA, "X-Real-IP", "192.0.2.7"}
	x.send("/v1/report", goodList(dpkg), 401, auth...)
	x.enroll(tokenA, "192.0.2.7", "web1")
	list := x.admin("GET", "/api/hosts", "", 200)
	if !strings.Contains(list, `"pending"`) || !strings.Contains(list, "Debian GNU/Linux 13") || strings.Contains(list, hashOf(tokenA)) {
		t.Error(list)
	}
	if n := x.count("SELECT COUNT(*) FROM targets"); n != 0 {
		t.Error("a host needs a decision before it becomes a target")
	}
	x.admin("PATCH", "/api/hosts/1", `{"accept":true,"name":"docker-host"}`, 400)
	x.admin("PATCH", "/api/hosts/1", `{"accept":true,"name":"../x"}`, 400)
	x.admin("PATCH", "/api/hosts/1", `{"accept":true,"name":"web-1"}`, 200)
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200) // Again: no second target.
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND name='web-1'"); n != 1 {
		t.Error(n)
	}
	if n := x.count("SELECT COUNT(*) FROM scans WHERE status='queued'"); n != 1 {
		t.Error("scans:", n)
	}
	root, rep, err := x.a.hostRoot(1, t.TempDir())
	if b, _ := os.ReadFile(root + "/var/lib/dpkg/status"); err != nil || string(b) != dpkg || rep.Kernel != "6.12.1" {
		t.Error(err, rep.Kernel, string(b))
	}

	// The same list again starts no scan, and a different list starts one.
	x.a.db.Exec("UPDATE scans SET status='done'")
	x.a.db.Exec("UPDATE targets SET tried_image_id=image_id,last_scan_at=1")
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth...)
	x.send("/v1/report", goodList(dpkg), 429, auth...)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE status='queued'"); n != 0 {
		t.Error("the list is the same, but there is a scan")
	}
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg+"Package: new\nVersion: 1\n"), 200, auth...)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE trigger='packages changed'"); n != 1 {
		t.Error("the list is new, but there is no scan")
	}

	// A new address
	auth[3] = "198.51.100.1"
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 403, auth...)
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "198.51.100.1") }) {
		t.Error(p)
	}
	x.admin("PATCH", "/api/hosts/1", `{"refused_ip":"203.0.113.1"}`, 400)
	x.admin("PATCH", "/api/hosts/1", `{"refused_ip":"198.51.100.1"}`, 200)
	x.send("/v1/report", goodList(dpkg), 200, auth...)
	x.admin("PATCH", "/api/hosts/1", `{"pin_ip":false}`, 200)
	auth[3] = "203.0.113.9"
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth...)

	x.a.db.Exec("UPDATE hosts SET last_report=last_report-50*3600")
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "sent no report since") }) {
		t.Error(p)
	}
	if err := localReport(t, x.a, "unix:///none"); err != nil || x.count("SELECT present FROM targets WHERE host_id=1") != 1 {
		t.Error("the inventory of this server must not change other hosts:", err)
	}

	x.admin("DELETE", "/api/hosts/1", "", 200)
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 401, auth...)
	if n := x.count("SELECT COUNT(*) FROM targets"); n != 0 {
		t.Error("the target is still here")
	}
	if _, err := os.Stat(x.a.hostFile(1)); err == nil {
		t.Error("the package list is still here")
	}
	log := ""
	for _, e := range entries(t, x.a) {
		log += e["action"].(string) + ": " + e["detail"].(string) + "\n"
	}
	for _, s := range []string{"Code for a new host made", "Host registered: web1 from 192.0.2.7, with a code of nico", "Host changed: web-1: accepted, name: web1 → web-1", "address 198.51.100.1 permitted", "Host deleted: web-1"} {
		if !strings.Contains(log, s) {
			t.Errorf("%q is not in the audit log:\n%s", s, log)
		}
	}
}

func TestEnrollCode(t *testing.T) {
	x := hostsApp(t)
	code := x.code()
	hdr := func(c, token string) []string {
		return []string{"X-Enroll-Code", c, "Authorization", "Bearer " + token, "X-Real-IP", "192.0.2.7"}
	}
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(strings.Repeat("A", 26), tokenA)...)
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(code, "short")...)
	x.send("/v1/enroll", []byte("no report"), 400, hdr(code, tokenA)...)
	x.send("/v1/enroll", goodList(dpkg), 200, hdr(code, tokenA)...)
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(code, tokenB)...) // One time only.
	old := x.code()
	x.a.db.Exec("UPDATE host_codes SET until=?", now()-120)
	x.send("/v1/enroll", goodList(dpkg), 200, hdr(old, tokenB)...) // The file of the ingest still has the old time.
	if n := x.count("SELECT COUNT(*) FROM hosts"); n != 1 {
		t.Error("Bilgewatch must examine the time again:", n)
	}
	x.a.writeAuth()
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(old, tokenB)...)
}

func TestReportIsChecked(t *testing.T) {
	for name, change := range map[string]func(*agentReport){
		"path":            func(r *agentReport) { r.Files["../../etc/passwd"] = nil },
		"other file":      func(r *agentReport) { r.Files["etc/shadow"] = nil },
		"large file":      func(r *agentReport) { r.Files["etc/debian_version"] = make([]byte, 2000) },
		"no system":       func(r *agentReport) { delete(r.Files, "etc/os-release") },
		"image name":      func(r *agentReport) { r.Inventory.Images[0].Name = "a;reboot" },
		"image option":    func(r *agentReport) { r.Inventory.Images[0].Name = "--privileged" },
		"image ID":        func(r *agentReport) { r.Inventory.Images[0].ImageID = "sha256:../../../x" },
		"image twice":     func(r *agentReport) { r.Inventory.Images = append(r.Inventory.Images, r.Inventory.Images[0]) },
		"container name":  func(r *agentReport) { r.Inventory.Containers[0].Name = "a b" },
		"container image": func(r *agentReport) { r.Inventory.Containers[0].ImageName = "$(id)" },
		"new image":       func(r *agentReport) { r.Inventory.Containers[0].Wanted = "a\nb" },
		"folder":          func(r *agentReport) { r.Inventory.Containers[0].Workdir = "/srv\n/x" },
		"container twice": func(r *agentReport) {
			r.Inventory.Containers = append(r.Inventory.Containers, r.Inventory.Containers[0])
		},
		"container of it":   func(r *agentReport) { r.Inventory.Images[0].Containers = []containerRef{{Name: "<b>"}} },
		"too many images":   func(r *agentReport) { r.Inventory.Images = make([]imageTarget, maxTargets+1) },
		"images, no Docker": func(r *agentReport) { r.Docker = false },
		"failed ID":         func(r *agentReport) { r.Failed = map[string]string{"x": "y"} },
	} {
		r := dockerReport(imageTarget{Name: "app:1", ImageID: idA})
		if err := r.check(false); err != nil {
			t.Fatal(err)
		}
		change(&r)
		if r.check(false) == nil {
			t.Error(name)
		}
	}
	r := testReport(dpkg)
	r.Hostname = "a<b>\x01c"
	if r.check(false) != nil || r.Hostname != "a-b-c" {
		t.Error(r.Hostname)
	}
	for name, change := range map[string]func(*imageReport){
		"ID": func(r *imageReport) { r.ImageID = "../x" }, "no list": func(r *imageReport) { r.List = nil }, "layer": func(r *imageReport) { r.Meta.DiffIDs = []string{"x,y"} },
	} {
		r := testImage(idA)
		if change(&r); r.check() == nil {
			t.Error(name)
		}
	}
	// 200 MB of zeros are small in the upload. The ingest must stop.
	x := hostsApp(t)
	x.send("/v1/enroll", packed(make([]byte, 200<<20)), 400, "Authorization", "Bearer "+tokenA, "X-Enroll-Code", x.code(), "X-Real-IP", "192.0.2.7")
	x.send("/v1/enroll", make([]byte, maxUpload+1), 400, "Authorization", "Bearer "+tokenA, "X-Enroll-Code", x.code(), "X-Real-IP", "192.0.2.7")
}

func (x *agentTest) dockerHost(token, name string, images ...imageTarget) []string {
	x.Helper()
	x.enroll(token, "192.0.2.7", name)
	id := x.count("SELECT MAX(id) FROM hosts")
	x.admin("PATCH", fmt.Sprintf("/api/hosts/%d", id), `{"accept":true}`, 200)
	auth := []string{"Authorization", "Bearer " + token, "X-Real-IP", "192.0.2.7"}
	x.send("/v1/report", packed(dockerReport(images...)), 200, auth...)
	return auth
}

func TestDockerHost(t *testing.T) {
	x := hostsApp(t)
	x.a.db.Exec("INSERT INTO targets(id,kind,name,image_id,in_use,first_seen,last_seen,diff_ids) VALUES(50,'image','app:1','sha256:local',1,1,1,?)", idA)
	auth := x.dockerHost(tokenA, "web1", imageTarget{Name: "app:1", ImageID: idA, Containers: []containerRef{{Name: "web", State: "running"}}}, imageTarget{Name: "tool:1", ImageID: idB})
	other := x.dockerHost(tokenB, "web2", imageTarget{Name: "app:1", ImageID: idB})
	if n := x.count("SELECT COUNT(*) FROM targets WHERE kind='image' AND name='app:1' AND present=1"); n != 3 {
		t.Error("three hosts have this image:", n)
	}
	if n := x.count("SELECT COUNT(*) FROM scans s JOIN targets t ON t.id=s.target_id WHERE t.kind='image' AND t.host_id>0"); n != 0 {
		t.Error("without contents, a scan is not possible")
	}
	x.send("/v1/image", packed(testImage(idA)), 200, auth...)
	if n := x.count("SELECT COUNT(*) FROM scans s JOIN targets t ON t.id=s.target_id WHERE t.kind='image' AND t.host_id=1 AND t.name='app:1'"); n != 1 {
		t.Error("no scan for the image:", n)
	}
	// An image that the host does not have, and the token of a different host.
	x.send("/v1/image", packed(testImage("sha256:"+strings.Repeat("c", 64))), 200, auth...)
	if es, _ := os.ReadDir(filepath.Join(x.a.hostDir(1), "images")); len(es) != 1 {
		t.Error(es)
	}
	x.send("/v1/image", packed(testImage(idA)), 200, other...)
	if es, _ := os.ReadDir(filepath.Join(x.a.hostDir(2), "images")); len(es) != 0 {
		t.Error(es)
	}
	x.send("/v1/image", packed(testImage(idA)), 401, "X-Real-IP", "192.0.2.7", "Authorization", "Bearer "+strings.Repeat("c", 64))

	// The page of an image only shows containers and base images of the same host.
	x.a.db.Exec("UPDATE targets SET diff_ids=? WHERE host_id=1 AND name='tool:1'", idA+","+idB)
	id := x.count("SELECT id FROM targets WHERE host_id=1 AND name='tool:1'")
	if s := x.admin("GET", fmt.Sprintf("/api/targets/%d", id), "", 200); strings.Contains(s, `"base"`) {
		t.Error("the image of a different host is not a base image")
	}
	if s := x.admin("GET", "/api/targets/50", "", 200); !strings.Contains(s, `"related":[]`) || !strings.Contains(s, `"derived":[]`) {
		t.Error(s)
	}
	var act struct {
		Cleanup struct {
			Items    []map[string]any
			Dangling []map[string]float64
		}
	}
	json.Unmarshal([]byte(x.admin("GET", "/api/actions?host=1", "", 200)), &act)
	if len(act.Cleanup.Items) != 1 || len(act.Cleanup.Dangling) != 1 || act.Cleanup.Dangling[0]["n"] != 2 {
		t.Errorf("%+v", act)
	}

	// Docker does not answer: the images stay. Without Docker they go away.
	r := testReport(dpkg)
	r.Docker, r.DockerError = true, "connection refused"
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", packed(r), 200, auth...)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND present=1"); n != 4 {
		t.Error("the images must stay:", n)
	}
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "connection refused") }) {
		t.Error(p)
	}
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth...)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND present=1"); n != 1 {
		t.Error("only the host must stay:", n)
	}
	if es, _ := os.ReadDir(filepath.Join(x.a.hostDir(1), "images")); len(es) != 0 {
		t.Error(es)
	}
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id<>1 AND present=1 AND kind='image'"); n != 2 {
		t.Error("the images of other hosts must stay:", n)
	}
}

// fakeDocker answers like the Docker of a small server.
func fakeDocker(t *testing.T, sock string) *http.Server {
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/images/json"):
			fmt.Fprintf(w, `[{"Id":%q,"RepoTags":["app:1"],"Size":1000}]`, idA)
		case strings.HasSuffix(p, "/containers/json"):
			fmt.Fprintf(w, `[{"Id":"c1","Names":["/web"],"Image":"app:1","ImageID":%q,"State":"running"}]`, idA)
		case strings.HasSuffix(p, "/containers/c1/json"):
			io.WriteString(w, `{"Id":"c1","Name":"/web","Config":{"Image":"app:1"},"HostConfig":{"Privileged":true}}`)
		case strings.HasSuffix(p, "/containers/c1/changes"): // The answer of the proxy
			io.WriteString(w, `{"list":[{"path":"/tmp/miner","size":9}]}`)
		case strings.HasSuffix(p, "/volumes"):
			io.WriteString(w, `{"Volumes":[{"Name":"shop_db","CreatedAt":"2026-01-02T03:04:05Z","Mountpoint":"/secret"},{"Name":"aaaa","Labels":{"com.docker.volume.anonymous":""}},{"Name":"bbbb","Labels":{"com.docker.volume.anonymous":""}},{"Name":"new"}]}`)
		case strings.HasSuffix(p, "/system/df"):
			io.WriteString(w, `{"Volumes":[{"Name":"shop_db","UsageData":{"Size":500}},{"Name":"aaaa","UsageData":{"Size":100}},{"Name":"bbbb","UsageData":{"Size":20}},{"Name":"other","UsageData":{"Size":9}}]}`)
		case strings.HasSuffix(p, "/json"):
			fmt.Fprintf(w, `{"Id":%q}`, idA)
		default:
			io.WriteString(w, "OK")
		}
	})}
	go s.Serve(l)
	return s
}

// The real agent sends to the real ingest with TLS. Only the scanners are not real.
func TestAgentSends(t *testing.T) {
	x := hostsApp(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Real-IP", "127.0.0.1") // Like nginx
		x.in.ServeHTTP(w, r)
	}))
	defer srv.Close()
	d := t.TempDir()
	for n, s := range map[string]string{"etc/os-release": osRelease, "var/lib/dpkg/status": dpkg} {
		os.MkdirAll(filepath.Dir(filepath.Join(d, "root", n)), 0o700)
		os.WriteFile(filepath.Join(d, "root", n), []byte(s), 0o600)
	}
	for _, p := range []string{"state/bin", "programs"} {
		os.MkdirAll(filepath.Join(d, p), 0o700)
	}
	x.ingest.programs = d + "/programs"
	os.WriteFile(d+"/programs/trivy", []byte("trivy"), 0o600)
	os.WriteFile(d+"/programs/syft", []byte("changed"), 0o600)
	trivyHash, syftHash = hashOf("trivy"), hashOf("syft")
	defer func() { trivyHash, syftHash = "", "" }()
	g := &agent{app: &App{cfg: Config{DataDir: d + "/state", DockerHost: "unix://" + d + "/docker.sock"}}, url: srv.URL, token: tokenA, root: d + "/root", docker: d + "/docker.sock", cl: srv.Client(), pause: time.Millisecond}
	send := func(want string) {
		t.Helper()
		x.ingest.last, g.bin, g.binErr = map[string]time.Time{}, "", nil
		if err := g.send(t.Context()); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Fatalf("%v, want %q", err, want)
		}
		x.a.readSpool(x.a.cfg.AgentIn, false)
	}
	send("refused this server")
	x.enroll(tokenA, "127.0.0.1", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	send("")
	if n := x.count("SELECT docker FROM hosts"); n != 0 {
		t.Error("there is no Docker")
	}

	// Now somebody installs Docker. The agent finds it without a new installation.
	docker := fakeDocker(t, d+"/docker.sock")
	defer docker.Close()
	send("1 images or directories have no list")
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND present=1"); n != 3 {
		t.Error("host, image and container:", n)
	}
	if b, _ := os.ReadFile(d + "/state/bin/trivy"); string(b) != "trivy" {
		t.Error("the scanner is missing")
	}
	if _, err := os.Stat(d + "/state/bin/syft"); err == nil {
		t.Error("a scanner with a wrong checksum")
	}
	send("1 images or directories have no list") // The next report has the error.
	if n := x.count("SELECT COUNT(*) FROM targets WHERE kind='image' AND last_error LIKE '%correct checksum%'"); n != 1 {
		t.Error("the error of the agent is missing")
	}

	os.WriteFile(d+"/programs/syft", []byte("syft"), 0o600)
	b, _ := json.Marshal(testImage(idA))
	os.WriteFile(d+"/state/images/"+idA[7:]+".json", b, 0o600)
	os.WriteFile(d+"/state/tools.txt", []byte(agentVersion()), 0o600)
	send("")
	if n := x.count("SELECT COUNT(*) FROM targets WHERE kind='image' AND sbom_id=image_id"); n != 1 {
		t.Error("the contents of the image are missing")
	}
	send("")
	if n := x.count("SELECT COUNT(*) FROM targets WHERE kind='image' AND last_error=''"); n != 1 {
		t.Error("the old error is still here")
	}
	// The agent looked into the container. A scan makes a finding, and it goes away with the program.
	container := target{ID: int64(x.count("SELECT id FROM targets WHERE kind='container'")), Kind: "container", Name: "web", Host: 1}
	scan := func(want int) {
		t.Helper()
		if err := x.a.scanTarget(t.Context(), 1, container); err != nil {
			t.Fatal(err)
		}
		if n := x.count("SELECT COUNT(*) FROM findings f JOIN rules r ON r.id=f.rule WHERE f.class='compromise' AND f.sev=3 AND f.pkg='/tmp/miner' AND r.title<>'' AND f.resolved_at=0"); n != want {
			t.Error("the finding for the new program:", n)
		}
	}
	scan(1)
	for id := range g.state.Containers {
		g.state.Containers[id] = checkedContainer{Time: now(), Programs: &containerPrograms{List: []containerProgram{}}}
	}
	if err := g.save(); err != nil {
		t.Fatal(err)
	}
	send("")
	scan(0)
	// A redirect would give the token to a different server.
	bad := httptest.NewTLSServer(http.RedirectHandler("https://example.org/", 302))
	defer bad.Close()
	c := agentClient()
	c.Transport = bad.Client().Transport
	g.cl, g.url, g.state.Sent = c, bad.URL, time.Time{}
	if err := g.post(t.Context(), "/v1/report", nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Error(err)
	}
}

func TestAgentUnits(t *testing.T) {
	for n, u := range agentUnits("https://agents.example.org") {
		if strings.Contains(u, "Docker.sock") || n == ".service" && (!strings.Contains(u, "User=bilgewatch-agent") || strings.Contains(u, "/var/run/docker.sock")) {
			t.Error(n, u)
		}
	}
	for _, args := range [][]string{nil, {"install"}, {"send", "x"}, {"--help"}} {
		if agentMain(t.Context(), args) == nil {
			t.Error(args)
		}
	}
}

// An attacker who controls the ingest can write each file into the folder.
func TestSpoolIsNotTrusted(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	in, secret := x.a.cfg.AgentIn, filepath.Join(x.a.cfg.DataDir, "registries.json")
	os.WriteFile(secret, []byte(`{"token":"x"}`), 0o600)
	os.Symlink(secret, in+"/report-1.json")
	if err := syscall.Mkfifo(in+"/report-2.json", 0o600); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(in+"/report-3.json/x", 0o700)
	rep := agentReport{Token: hashOf(tokenA), Files: map[string][]byte{"etc/os-release": []byte("x"), "var/lib/dpkg/status": []byte("x"), "../../evil": []byte("x")}}
	b, _ := json.Marshal(rep)
	os.WriteFile(in+"/report-01.json", b, 0o600)
	b, _ = json.Marshal(imageReport{Token: hashOf(tokenA), ImageID: "sha256:../../x", List: json.RawMessage("{}")})
	os.WriteFile(in+"/image-1-ABCDEFGHIJKLMNOPQRSTUVWXYZ.json", b, 0o600)
	b, _ = json.Marshal(agentReport{Code: "x", Token: hashOf(tokenB), Files: map[string][]byte{"etc/os-release": []byte("x"), "var/lib/dpkg/status": []byte("x")}})
	os.WriteFile(in+"/enroll-"+idA[7:]+".json", b, 0o600) // This code does not exist.
	os.WriteFile(in+"/refused-1.json", b, 0o600)          // The token of a different host.
	done := make(chan bool)
	go func() { x.a.readSpool(x.a.cfg.AgentIn, false); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a pipe stops the program")
	}
	if es, _ := os.ReadDir(in); len(es) != 0 {
		t.Error(es)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error("the target of a link must stay")
	}
	if b, _ := os.ReadFile(x.a.hostFile(1)); !strings.Contains(string(b), "web1") || strings.Contains(string(b), "evil") {
		t.Error("a bad file replaced the good report")
	}
	if x.count("SELECT COUNT(*) FROM hosts WHERE refused_ip=''") != 1 {
		t.Error("hosts")
	}
}

func TestHostFilter(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	x.a.db.Exec(`INSERT INTO targets(id,kind,name,in_use,first_seen,last_seen) VALUES(50,'image','app:1',1,1,1)`)
	x.a.db.Exec(`INSERT INTO rules(id,class) VALUES('CVE-1','vuln'),('CVE-2','vuln')`)
	x.a.db.Exec(`INSERT INTO findings(target_id,fp,class,rule,pkg,sev,first_seen,last_seen) SELECT id,'a','vuln',CASE WHEN host_id=1 THEN 'CVE-1' ELSE 'CVE-2' END,'ssl',4,1,1 FROM targets`)
	x.a.db.Exec(`INSERT INTO packages SELECT id,'ssl'||host_id,'1','debian','','','','' FROM targets`)
	if err := x.a.snapshot(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, client, local string }{{"findings", "CVE-1", "CVE-2"}, {"packages", "ssl1", "ssl0"}, {"targets", "web1", "app:1"}, {"graph?cve=CVE-1", "CVE-1", ""}} {
		sep := map[bool]string{true: "&", false: "?"}[strings.Contains(c.path, "?")]
		one, local, every := x.admin("GET", "/api/"+c.path+sep+"host=1", "", 200), x.admin("GET", "/api/"+c.path+sep+"host=0", "", 200), x.admin("GET", "/api/"+c.path, "", 200)
		if !strings.Contains(one, c.client) || strings.Contains(local, c.client) && c.local != "" || !strings.Contains(every, c.client) || c.local != "" && (strings.Contains(one, c.local) || !strings.Contains(local, c.local)) {
			t.Errorf("%s:\n%s\n%s\n%s", c.path, one, local, every)
		}
	}
	for host, want := range map[string]float64{"": 2, "0": 1, "1": 1, "9": 0} {
		var s struct {
			Counts map[string]float64
			Trend  []map[string]any
		}
		json.Unmarshal([]byte(x.admin("GET", "/api/summary?scope=in_use&host="+host, "", 200)), &s)
		if s.Counts["total"] != want || want > 0 && (len(s.Trend) != 1 || s.Trend[0]["critical"] != want) {
			t.Errorf("host %q: %+v", host, s)
		}
		x.admin("GET", "/api/actions?scope=in_use&host="+host, "", 200)
	}
}

func TestSameAddress(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"192.0.2.1", "192.0.2.1", true}, {"192.0.2.1", "192.0.2.2", false}, {"2001:db8::1", "2001:db8::2", true}, {"2001:db8::1", "2001:db8:0:1::1", false}, {"192.0.2.1", "2001:db8::1", false}, {"192.0.2.1", "", false}} {
		if sameAddress(c.a, c.b) != c.want {
			t.Error(c)
		}
	}
}

// A system without dpkg, for example Rocky Linux, sends only its Docker data. This must be visible.
func TestHostWithoutPackages(t *testing.T) {
	x := hostsApp(t)
	x.a.setSetting("auto_scan", "0")
	auth := []string{"Authorization", "Bearer " + tokenA, "X-Real-IP", "192.0.2.7"}
	rep := dockerReport(imageTarget{Name: "app:1", ImageID: idA})
	rep.Files = map[string][]byte{"etc/os-release": []byte(`PRETTY_NAME="Rocky Linux 9.7"`)}
	report := func(r agentReport) {
		t.Helper()
		x.ingest.last = map[string]time.Time{}
		x.send("/v1/report", packed(r), 200, auth...)
	}
	x.send("/v1/enroll", packed(rep), 200, "Authorization", auth[1], "X-Enroll-Code", x.code(), "X-Real-IP", "192.0.2.7")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	report(rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND kind='host'"); n != 0 {
		t.Error("a host without packages must not look like an examined target")
	}
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND present=1 AND kind IN('image','container')"); n != 2 {
		t.Error("the Docker data is missing:", n)
	}
	for _, p := range []string{"/api/hosts", "/api/updates"} {
		if s := x.admin("GET", p, "", 200); !strings.Contains(s, `"no_packages":true`) {
			t.Error(p, s)
		}
	}
	if s := x.admin("GET", "/api/hosts", "", 200); !strings.Contains(s, "Rocky Linux 9.7") {
		t.Error(s)
	}
	lost := func() bool {
		p, err := x.a.problems(0)
		return err != nil || slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "does not send its packages anymore") })
	}
	if lost() {
		t.Error("the host never had packages, so nothing is lost")
	}
	// The host gets packages, and then they are gone. An attacker could do this to hide.
	report(dockerReport(imageTarget{Name: "app:1", ImageID: idA}))
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND kind='host' AND present=1"); n != 1 || lost() {
		t.Error("the host has packages now:", n)
	}
	report(rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND kind='host' AND present=1"); n != 0 || !lost() {
		t.Error("the packages are gone, but there is no message:", n)
	}
	if s := x.admin("GET", "/api/hosts", "", 200); !strings.Contains(s, `"target_id":null`) {
		t.Error("the page still has a link to the old target:", s)
	}
	rep.Files = nil
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 400, auth...)
}

// Docker makes empty folders for the paths of the Compose file that a system without dpkg does not have.
func TestCollectWithoutPackages(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"etc/debian_version", "var/lib/dpkg", "usr/local/bin", "opt/tool"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(root+"/etc/os-release", []byte("ID=rocky"), 0o644)
	os.WriteFile(root+"/opt/tool/tool", []byte("\x7fELF of an rpm package"), 0o755)
	for _, spool := range []string{"", "x"} {
		g := &agent{app: &App{cfg: Config{DockerHost: "tcp://127.0.0.1:1"}}, root: root, spool: spool, docker: "/none", pause: time.Millisecond}
		g.lookForPrograms()
		rep, err := g.collect(t.Context())
		if err != nil || rep.hasPackages() || string(rep.Files["etc/os-release"]) != "ID=rocky" {
			t.Error(err, rep.Files)
		}
		if rep.Programs != nil || g.places != nil || rep.System != nil || rep.Signs != nil || rep.Updates != nil {
			t.Errorf("without dpkg, these checks are wrong: %+v %v", rep, g.places)
		}
	}
}
