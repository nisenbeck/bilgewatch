package server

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

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/ingest"
	"bilgewatch/internal/scan"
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

func testReport(status string) agent.Report {
	return agent.Report{Hostname: "web1", Kernel: "6.12.1", Version: "1", Files: map[string][]byte{"etc/os-release": []byte(osRelease), "etc/debian_version": []byte("13.1\n"), "var/lib/dpkg/status": []byte(status)}}
}

func goodList(status string) []byte { return packed(testReport(status)) }

var idA, idB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

func dockerReport(images ...docker.Image) agent.Report {
	r := testReport(dpkg)
	r.Docker, r.Inventory = true, &docker.Inventory{Images: images, Dangling: 2, DanglingSize: 1000}
	r.Inventory.Containers = []docker.ContainerInfo{{Name: "web", Hash: "h1", ImageName: images[0].Name, Running: true, Project: "shop", Service: "web", Workdir: "/srv/shop"}}
	return r
}

func testImage(id string) agent.ImageReport {
	r := agent.ImageReport{ImageID: id, List: json.RawMessage(`{"bomFormat":"CycloneDX"}`)}
	r.Meta.DiffIDs = []string{idA}
	return r
}

type agentTest struct {
	*testing.T
	a      *App
	h, in  http.Handler
	ingest *ingest.Server
}

func hostsApp(t *testing.T) *agentTest {
	a, h := testApp(t)
	d := a.cfg.DataDir
	a.cfg.AgentURL, a.cfg.AgentIn, a.cfg.AgentAuth, a.cfg.HostLabel, a.cfg.BackupDir = "https://agents.example.org", d+"/in", d+"/auth", "docker-host", "off"
	os.Mkdir(a.cfg.AgentIn, 0o700)
	os.Mkdir(a.cfg.AgentAuth, 0o700)
	g := ingest.New(a.cfg.AgentIn, a.cfg.AgentAuth)
	return &agentTest{t, a, h, g.Routes(), g}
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
	if !strings.Contains(list, `"pending"`) || !strings.Contains(list, "Debian GNU/Linux 13") || strings.Contains(list, common.HashOf(tokenA)) {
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
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth...)
	x.send("/v1/report", goodList(dpkg), 429, auth...)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE status='queued'"); n != 0 {
		t.Error("the list is the same, but there is a scan")
	}
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg+"Package: new\nVersion: 1\n"), 200, auth...)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE trigger='packages changed'"); n != 1 {
		t.Error("the list is new, but there is no scan")
	}

	// A new address
	auth[3] = "198.51.100.1"
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 403, auth...)
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "198.51.100.1") }) {
		t.Error(p)
	}
	x.admin("PATCH", "/api/hosts/1", `{"refused_ip":"203.0.113.1"}`, 400)
	x.admin("PATCH", "/api/hosts/1", `{"refused_ip":"198.51.100.1"}`, 200)
	x.send("/v1/report", goodList(dpkg), 200, auth...)
	x.admin("PATCH", "/api/hosts/1", `{"pin_ip":false}`, 200)
	auth[3] = "203.0.113.9"
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth...)

	x.a.db.Exec("UPDATE hosts SET last_report=last_report-50*3600")
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "sent no report since") }) {
		t.Error(p)
	}
	if err := localReport(t, x.a, "unix:///none"); err != nil || x.count("SELECT present FROM targets WHERE host_id=1") != 1 {
		t.Error("the inventory of this server must not change other hosts:", err)
	}

	x.admin("DELETE", "/api/hosts/1", "", 200)
	x.ingest.Last = map[string]time.Time{}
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
	x.a.db.Exec("UPDATE host_codes SET until=?", common.Now()-120)
	x.send("/v1/enroll", goodList(dpkg), 200, hdr(old, tokenB)...) // The file of the ingest still has the old time.
	if n := x.count("SELECT COUNT(*) FROM hosts"); n != 1 {
		t.Error("Bilgewatch must examine the time again:", n)
	}
	x.a.writeAuth()
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(old, tokenB)...)
}

func TestReportIsChecked(t *testing.T) {
	for name, change := range map[string]func(*agent.Report){
		"path":            func(r *agent.Report) { r.Files["../../etc/passwd"] = nil },
		"other file":      func(r *agent.Report) { r.Files["etc/shadow"] = nil },
		"large file":      func(r *agent.Report) { r.Files["etc/debian_version"] = make([]byte, 2000) },
		"no system":       func(r *agent.Report) { delete(r.Files, "etc/os-release") },
		"image name":      func(r *agent.Report) { r.Inventory.Images[0].Name = "a;reboot" },
		"image option":    func(r *agent.Report) { r.Inventory.Images[0].Name = "--privileged" },
		"image ID":        func(r *agent.Report) { r.Inventory.Images[0].ImageID = "sha256:../../../x" },
		"image twice":     func(r *agent.Report) { r.Inventory.Images = append(r.Inventory.Images, r.Inventory.Images[0]) },
		"container name":  func(r *agent.Report) { r.Inventory.Containers[0].Name = "a b" },
		"container image": func(r *agent.Report) { r.Inventory.Containers[0].ImageName = "$(id)" },
		"new image":       func(r *agent.Report) { r.Inventory.Containers[0].Wanted = "a\nb" },
		"folder":          func(r *agent.Report) { r.Inventory.Containers[0].Workdir = "/srv\n/x" },
		"container twice": func(r *agent.Report) {
			r.Inventory.Containers = append(r.Inventory.Containers, r.Inventory.Containers[0])
		},
		"container of it":   func(r *agent.Report) { r.Inventory.Images[0].Containers = []docker.ContainerRef{{Name: "<b>"}} },
		"too many images":   func(r *agent.Report) { r.Inventory.Images = make([]docker.Image, agent.MaxTargets+1) },
		"images, no Docker": func(r *agent.Report) { r.Docker = false },
		"failed ID":         func(r *agent.Report) { r.Failed = map[string]string{"x": "y"} },
	} {
		r := dockerReport(docker.Image{Name: "app:1", ImageID: idA})
		if err := r.Check(false); err != nil {
			t.Fatal(err)
		}
		change(&r)
		if r.Check(false) == nil {
			t.Error(name)
		}
	}
	r := testReport(dpkg)
	r.Hostname = "a<b>\x01c"
	if r.Check(false) != nil || r.Hostname != "a-b-c" {
		t.Error(r.Hostname)
	}
	for name, change := range map[string]func(*agent.ImageReport){
		"ID": func(r *agent.ImageReport) { r.ImageID = "../x" }, "no list": func(r *agent.ImageReport) { r.List = nil }, "layer": func(r *agent.ImageReport) { r.Meta.DiffIDs = []string{"x,y"} },
	} {
		r := testImage(idA)
		if change(&r); r.Check() == nil {
			t.Error(name)
		}
	}
	// 200 MB of zeros are small in the upload. The ingest must stop.
	x := hostsApp(t)
	x.send("/v1/enroll", packed(make([]byte, 200<<20)), 400, "Authorization", "Bearer "+tokenA, "X-Enroll-Code", x.code(), "X-Real-IP", "192.0.2.7")
	x.send("/v1/enroll", make([]byte, ingest.MaxUpload+1), 400, "Authorization", "Bearer "+tokenA, "X-Enroll-Code", x.code(), "X-Real-IP", "192.0.2.7")
}

func (x *agentTest) dockerHost(token, name string, images ...docker.Image) []string {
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
	auth := x.dockerHost(tokenA, "web1", docker.Image{Name: "app:1", ImageID: idA, Containers: []docker.ContainerRef{{Name: "web", State: "running"}}}, docker.Image{Name: "tool:1", ImageID: idB})
	other := x.dockerHost(tokenB, "web2", docker.Image{Name: "app:1", ImageID: idB})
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
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", packed(r), 200, auth...)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND present=1"); n != 4 {
		t.Error("the images must stay:", n)
	}
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "connection refused") }) {
		t.Error(p)
	}
	x.ingest.Last = map[string]time.Time{}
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
	x.ingest.Programs = d + "/programs"
	os.WriteFile(d+"/programs/trivy", []byte("trivy"), 0o600)
	os.WriteFile(d+"/programs/syft", []byte("changed"), 0o600)
	agent.TrivyHash, agent.SyftHash = common.HashOf("trivy"), common.HashOf("syft")
	defer func() { agent.TrivyHash, agent.SyftHash = "", "" }()
	g := &agent.Agent{Run: scan.Runner{DataDir: d + "/state", DockerHost: "unix://" + d + "/docker.sock"}, URL: srv.URL, Token: tokenA, Root: d + "/root", Docker: d + "/docker.sock", HTTP: srv.Client(), Pause: time.Millisecond}
	send := func(want string) {
		t.Helper()
		x.ingest.Last, g.Bin, g.BinErr = map[string]time.Time{}, "", nil
		if err := g.Send(t.Context()); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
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
	fake := fakeDocker(t, d+"/docker.sock")
	defer fake.Close()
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
	os.WriteFile(d+"/state/tools.txt", []byte(agent.Version()), 0o600)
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
	for id := range g.State.Containers {
		g.State.Containers[id] = agent.CheckedContainer{Time: common.Now(), Programs: &docker.Programs{List: []docker.Program{}}}
	}
	if err := g.Save(); err != nil {
		t.Fatal(err)
	}
	send("")
	scan(0)
	// A redirect would give the token to a different server.
	bad := httptest.NewTLSServer(http.RedirectHandler("https://example.org/", 302))
	defer bad.Close()
	c := agent.HTTPClient()
	c.Transport = bad.Client().Transport
	g.HTTP, g.URL, g.State.Sent = c, bad.URL, time.Time{}
	if err := g.Post(t.Context(), "/v1/report", nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Error(err)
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
	rep := agent.Report{Token: common.HashOf(tokenA), Files: map[string][]byte{"etc/os-release": []byte("x"), "var/lib/dpkg/status": []byte("x"), "../../evil": []byte("x")}}
	b, _ := json.Marshal(rep)
	os.WriteFile(in+"/report-01.json", b, 0o600)
	b, _ = json.Marshal(agent.ImageReport{Token: common.HashOf(tokenA), ImageID: "sha256:../../x", List: json.RawMessage("{}")})
	os.WriteFile(in+"/image-1-ABCDEFGHIJKLMNOPQRSTUVWXYZ.json", b, 0o600)
	b, _ = json.Marshal(agent.Report{Code: "x", Token: common.HashOf(tokenB), Files: map[string][]byte{"etc/os-release": []byte("x"), "var/lib/dpkg/status": []byte("x")}})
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

// A system without dpkg, for example Rocky Linux, sends only its Docker data. This must be visible.
func TestHostWithoutPackages(t *testing.T) {
	x := hostsApp(t)
	x.a.setSetting("auto_scan", "0")
	auth := []string{"Authorization", "Bearer " + tokenA, "X-Real-IP", "192.0.2.7"}
	rep := dockerReport(docker.Image{Name: "app:1", ImageID: idA})
	rep.Files = map[string][]byte{"etc/os-release": []byte(`PRETTY_NAME="Rocky Linux 9.7"`)}
	report := func(r agent.Report) {
		t.Helper()
		x.ingest.Last = map[string]time.Time{}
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
	report(dockerReport(docker.Image{Name: "app:1", ImageID: idA}))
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
	if _, _, err := x.a.hostRoot(1, t.TempDir()); err == nil {
		t.Error("a scan without packages would close all findings")
	}
	// The time and a flood of images must not delete the warning and the findings.
	x.a.db.Exec("INSERT INTO rules(id,class) VALUES('IOC-1','compromise')")
	x.a.db.Exec("INSERT INTO findings(target_id,fp,rule,class,sev,first_seen,last_seen) SELECT id,'x','IOC-1','compromise',4,1,1 FROM targets WHERE host_id=1 AND kind='host'")
	x.a.db.Exec("UPDATE targets SET last_seen=1 WHERE host_id=1 AND kind='host'")
	x.a.db.Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<600) INSERT INTO targets(host_id,kind,name,first_seen,last_seen,present) SELECT 1,'image','old'||i,2,2,0 FROM n")
	report(rep)
	if err := x.a.housekeeping(); err != nil {
		t.Fatal(err)
	}
	if n := x.count("SELECT COUNT(*) FROM findings WHERE rule='IOC-1'"); n != 1 || !lost() {
		t.Error("the traces of a host that hides its packages are gone:", n)
	}
	if n := x.count("SELECT COUNT(*) FROM targets WHERE name LIKE 'old%'"); n != 0 {
		t.Error("old images stay:", n)
	}
	rep.Files = nil
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 400, auth...)
	// The same warning for the server with Bilgewatch. After a new HOST_LABEL, the old name is not a loss.
	x.a.db.Exec("DELETE FROM hosts")
	x.a.db.Exec("INSERT INTO targets(host_id,kind,name,first_seen,last_seen,present) VALUES(0,'host','old',1,1,0),(0,'host','new',1,1,1)")
	if lost() {
		t.Error("a new name is not a loss")
	}
	if x.a.db.Exec("UPDATE targets SET present=0 WHERE host_id=0"); !lost() {
		t.Error("the local server lost its packages, but there is no message")
	}
}

// The tiles show these numbers. A host with a target that nobody examined must not look safe.
func TestUncheckedTargets(t *testing.T) {
	a, h := testApp(t)
	if _, err := a.db.Exec(`DELETE FROM targets; INSERT INTO targets(kind,name,host_id,in_use,enabled,present,first_seen,last_seen,last_scan_at,last_error,warning) VALUES
		('host','good',1,1,1,1,1,1,1,'',''),('image','new',1,1,1,1,1,1,0,'',''),('image','failed',1,1,1,1,1,1,1,'x',''),('image','partly',1,1,1,1,1,1,1,'','x'),
		('image','excluded',1,1,0,1,1,1,0,'',''),('image','gone',1,1,1,0,1,1,0,'',''),('image','unused',1,0,1,1,1,1,0,'',''),('host','excluded',2,1,0,1,1,1,1,'','')`); err != nil {
		t.Fatal(err)
	}
	if w := call(h, "GET", "/api/hosts?scope=in_use", ""); !strings.Contains(w.Body.String(), `"unchecked":[{"host_id":1,"n":3},{"host_id":2,"n":1}]`) {
		t.Error(w.Code, w.Body)
	}
}
