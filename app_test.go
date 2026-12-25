package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

const sample = `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"},"DiffIDs":["a","b"],
"ImageConfig":{"history":[{"created_by":"base"},{"created_by":"ENV","empty_layer":true},{"created_by":"RUN x"}]}},
"Results":[{"Target":"img (debian 12)","Class":"os-pkgs","Type":"debian",
"Packages":[{"ID":"libssl3@3","Name":"libssl3","SrcName":"openssl","Version":"3","Epoch":1,"InstalledFiles":["x"]},{"ID":"openssl@3","Name":"openssl","SrcName":"openssl","Version":"3"}],
"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgID":"libssl3@3","PkgName":"libssl3","InstalledVersion":"3","Severity":"HIGH","CVSS":{"nvd":{"V3Score":7.5}}},
{"VulnerabilityID":"CVE-1","PkgID":"openssl@3","PkgName":"openssl","InstalledVersion":"3","FixedVersion":"4","Severity":"HIGH"},
{"VulnerabilityID":"CVE-2","PkgID":"openssl@3","PkgName":"openssl","InstalledVersion":"3","Severity":"LOW"}]},
{"Target":"/k.pem","Class":"secret","Secrets":[{"RuleID":"private-key","Severity":"HIGH","Title":"Key","StartLine":2,"Match":"***"}]},
{"Target":"x","Class":"config","Type":"dockerfile","Packages":null,"Misconfigurations":[{"ID":"DS-1","Severity":"LOW","Status":"PASS"}]}]}`

func mustParse(t *testing.T, s string) *Report {
	t.Helper()
	r, err := parseReport(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNormalize(t *testing.T) {
	rep := mustParse(t, sample)
	n := normalize(rep, "")
	if len(n.Findings) != 3 {
		t.Fatalf("findings: %+v", n.Findings)
	}
	f := n.Findings[0]
	if f.Pkg != "openssl" || f.Fixed != "4" || f.Sev != sevHigh || !strings.Contains(f.Message, "libssl3, openssl") {
		t.Errorf("merge: %+v", f)
	}
	if n.Rules["CVE-1"].CVSS != 7.5 || n.Packages[0].Version != "1:3" {
		t.Errorf("rule or package: %+v %+v", n.Rules["CVE-1"], n.Packages[0])
	}
	l := layersOf(rep.Metadata)
	if l[0].Command != "base" || l[1].Command != "RUN x" {
		t.Errorf("layers: %+v", l)
	}
	if _, err := parseReport(strings.NewReader(sample[:300])); err == nil {
		t.Error("a truncated report must fail")
	}
}

func TestInactiveKernel(t *testing.T) {
	const run = "7.0.0-56-generic"
	for _, c := range []struct {
		pkg, src, running string
		want              bool
	}{
		{"linux-modules-7.0.0-34-generic", "linux-hwe-7.0", run, true},
		{"linux-modules-7.0.0-56-generic", "linux-hwe-7.0", run, false},
		{"linux-image-6.12.122+deb13-amd64", "linux", "6.12.122+deb13-amd64", false},
		{"linux-headers-6.12.122+deb13-common", "linux", "6.12.122+deb13-amd64", false},
		{"linux-image-6.12.121+deb13-amd64", "linux", "6.12.122+deb13-amd64", true},
		{"linux-image-6.12.90+deb13-amd64", "linux", "6.12.90+deb13.1-amd64", true},
		{"linux-image-6.1.0-28-amd64", "linux", "6.1.0-28-amd64", false},
		{"linux-image-6.12.1-own", "linux", "6.12.1-own", false},
		{"linux-libc-dev", "linux", run, true},
		{"linux-libc-dev", "linux", "", true},
		{"kernel-headers", "kernel", "", true},
		{"linux-pam", "linux-pam", "", false},
		{"openssl", "openssl", run, false},
	} {
		if got := inactiveKernel(c.pkg, c.src, c.running); got != c.want {
			t.Errorf("%s: %v", c.pkg, got)
		}
	}
}

func TestProxyPermits(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/v1.52/images/json", true}, {"HEAD", "/_ping", true}, {"GET", "/images/sha256:ab/get", true},
		{"GET", "/v1.52/images/ghcr.io/a/b:1/json", true}, {"GET", "/containers/json?all=1", true},
		{"POST", "/images/create", false}, {"DELETE", "/images/x", false}, {"POST", "/containers/create", false},
		{"GET", "/containers/abc/json", true}, {"GET", "/containers/abc/changes", true}, {"GET", "/signs", true}, {"POST", "/signs", false}, {"GET", "/containers/abc/signs", false}, {"GET", "/containers/abc/archive?path=/etc/shadow", false}, {"HEAD", "/containers/abc/archive?path=/x", false}, {"GET", "/containers/abc/top", false}, {"GET", "/containers/abc/json/../logs", false}, {"GET", "/containers/abc/logs", false}, {"GET", "/info", false}, {"GET", "/volumes", true}, {"GET", "/v1.52/system/df", true}, {"GET", "/volumes/abc", false}, {"DELETE", "/volumes/abc", false}, {"POST", "/volumes/prune", false}, {"GET", "/secrets", false},
		{"GET", "/images/../containers/abc/json", false}, {"GET", "/images/%2e%2e/containers/x/json", false}, {"POST", "/v1.52/images/json", false},
	} {
		if got := proxyPermits(httptest.NewRequest(c.method, c.path, nil)); got != c.want {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
}

func TestInventory(t *testing.T) {
	got := buildInventory(
		[]dockerImage{{ID: "sha256:1", RepoTags: []string{"redis:alpine", "redis:8"}}, {ID: "sha256:222222222222222"}, {ID: "sha256:3"}},
		[]dockerContainer{{Names: []string{"/r"}, Image: "redis:8", ImageID: "sha256:1", State: "running"}, {Names: []string{"/x"}, Image: "222", ImageID: "sha256:222222222222222", State: "exited"}}, nil)
	if len(got) != 3 || len(got[0].Containers) != 0 || got[1].Containers[0].Name != "r" || got[2].Name != "untagged:222222222222" {
		t.Errorf("%+v", got)
	}
	if withTag("localhost:5000/a") != "localhost:5000/a:latest" || withTag("a:1") != "a:1" {
		t.Error("withTag")
	}
}

func TestNextRun(t *testing.T) {
	at := func(s string) time.Time { x, _ := time.Parse("2006-01-02 15:04", s); return x }
	for _, c := range []struct {
		last string
		h    int
		want string
	}{
		{"2026-01-01 10:00", 24, "2026-01-02 03:00"}, {"2026-01-01 03:00", 24, "2026-01-02 03:00"}, {"2026-01-01 02:00", 24, "2026-01-01 03:00"},
		{"2026-01-01 03:01", 168, "2026-01-08 03:00"}, {"2026-01-01 10:00", 6, "2026-01-01 16:00"},
	} {
		if got := nextRun(at(c.last), c.h, "03:00"); !got.Equal(at(c.want)) {
			t.Errorf("%+v: %v", c, got)
		}
	}
	if !nextRun(time.Now(), 0, "03:00").IsZero() {
		t.Error("off")
	}
}

func testApp(t *testing.T) (*App, http.Handler) {
	dir := t.TempDir()
	db, err := openDB(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	users, err := openUsers(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(); users.Close() })
	if err := testUsers(users); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir+"/sbom", 0o700); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: Config{DataDir: dir, ScanDir: dir + "/none", HostRoot: dir + "/none", LocalIn: dir + "/local"}, db: db, users: users, wake: make(chan struct{}, 1)}
	if err := a.setSetting(requireTOTP, "0"); err != nil {
		t.Fatal(err)
	}
	return a, a.routes(fstest.MapFS{"index.html": {Data: []byte("hi")}})
}

// testUsers makes an admin and a reader. The token of each session is the name of the user.
func testUsers(db *sql.DB) error {
	_, err := db.Exec("INSERT INTO users(id,name,role,created_at,created_by) VALUES(1,'nico','admin',?1,''),(2,'guest','reader',?1,'nico');INSERT INTO sessions VALUES(?2,1,?1,?1),(?3,2,?1,?1)", now(), hashOf("nico"), hashOf("guest"))
	return err
}

// call sends a request as the admin "nico". The header "User" selects a different session, and "" is no session.
func call(h http.Handler, method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("User", "nico")
	for i := 0; i+1 < len(hdr); i += 2 {
		switch hdr[i] {
		case "Host":
			r.Host = hdr[i+1]
		case "RemoteAddr":
			r.RemoteAddr = hdr[i+1]
		}
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if u := r.Header.Get("User"); u != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie(r, "", 0).Name, Value: u})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// localReport is one run of the local agent, without its scanners.
func localReport(t *testing.T, a *App, docker string) error {
	t.Helper()
	c := a.cfg
	c.DataDir, c.DockerHost = a.cfg.DataDir+"/agent", docker
	for _, d := range []string{c.LocalIn, c.DataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	defer os.RemoveAll(c.LocalIn) // Without the folder, a scan does not wait for the agent.
	g := &agent{run: Runner{DataDir: c.DataDir, DockerHost: c.DockerHost}, spool: c.LocalIn, scanDir: c.ScanDir, root: c.HostRoot, pause: time.Millisecond, again: true}
	err := g.send(t.Context())
	a.readSpool(c.LocalIn, true)
	return err
}

// The full life of a finding: baseline, resolved, back again, exception.
func TestLifecycle(t *testing.T) {
	a, h := testApp(t)
	if w := call(h, "POST", "/api/targets", `{"ref":"alpine:3"}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	tg := target{ID: 1, Kind: "registry", Name: "alpine:3"}
	all := []string{"vuln", "secret", "misconfig"}
	full, empty := mustParse(t, sample), &Report{}
	save := func(rep *Report, classes []string, wantNew, wantResolved int) {
		t.Helper()
		var id int64
		if err := a.db.QueryRow("INSERT INTO scans(target_id,status,trigger,queued_at) VALUES(1,'running','t',1) RETURNING id").Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := a.save(id, tg, rep, normalize(rep, ""), classes, nil); err != nil {
			t.Fatal(err)
		}
		var n, r int
		a.db.QueryRow("SELECT new,resolved FROM scans WHERE id=?", id).Scan(&n, &r)
		if n != wantNew || r != wantResolved {
			t.Errorf("new=%d resolved=%d, want %d %d", n, r, wantNew, wantResolved)
		}
	}
	save(full, all, 0, 0)
	save(full, all, 0, 0)
	save(empty, []string{"vuln"}, 0, 2) // The secret stays open: this scan did not look for secrets.
	save(full, all, 2, 0)

	// The first runtime scan is a baseline, although the target has earlier scans.
	rt := mustParse(t, sample)
	vs, err := parseGrype(strings.NewReader(grypeSample))
	if err != nil {
		t.Fatal(err)
	}
	rt.Results = append(rt.Results, rResult{Class: "lang-pkgs", Type: ecoBinary, Packages: []rPackage{{Name: "node", Version: "20.20.2", FilePath: "/usr/local/bin/node"}}, Vulns: vs})
	withRuntime := append(slices.Clone(all), "runtime")
	save(rt, withRuntime, 0, 0)
	save(full, all, 0, 0) // The runtime scan failed: its findings stay.
	var n int
	a.db.QueryRow("SELECT COUNT(*) FROM findings WHERE eco='binary' AND resolved_at=0").Scan(&n)
	if n != 1 {
		t.Errorf("runtime findings: %d", n)
	}
	if err := a.save(1, tg, full, normalize(full, ""), all, []string{"runtime"}); err != nil {
		t.Fatal(err)
	}
	a.db.QueryRow("SELECT COUNT(*) FROM findings WHERE eco='binary'").Scan(&n)
	if n != 0 {
		t.Errorf("findings of a scanner that is off: %d", n)
	}

	has := func(path, want string) {
		t.Helper()
		if w := call(h, "GET", path, ""); w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	has("/api/findings?state=new", `"total":{"n":2}`)
	has("/api/findings?group=rule&q=openssl", `"total":{"n":2}`)
	has("/api/findings?q=%25", `"total":{"n":0}`)
	if w := call(h, "POST", "/api/ignores", `{"rule":"CVE-1","reason":"not used"}`, "User", "nico"); w.Code != 200 {
		t.Fatal(w.Body)
	}
	has("/api/ignores", `"created_by":"nico"`)
	has("/api/findings", `"total":{"n":2}`)
	has("/api/findings?state=ignored", `"total":{"n":1}`)
	if w := call(h, "DELETE", "/api/ignores/1", ""); w.Code != 200 {
		t.Fatal(w.Body)
	}
	has("/api/findings", `"total":{"n":3}`)
	for _, p := range []string{"/api/summary", "/api/summary?scope=in_use", "/api/actions", "/api/actions?scope=in_use", "/api/compare?a=1&b=1", "/api/registries", "/api/findings?fix=no", "/api/findings?fix=yes&pkg=openssl", "/api/targets", "/api/targets/1", "/api/rules/CVE-1", "/api/packages?q=ssl", "/api/scans", "/api/settings", "/api/status", "/api/findings.csv", "/", "/healthz"} {
		has(p, "")
	}
	if err := a.housekeeping(); err != nil {
		t.Error(err)
	}
	if err := localReport(t, a, "unix:///none"); err != nil {
		t.Error(err)
	}
}

func TestRequestProtection(t *testing.T) {
	_, h := testApp(t)
	for _, c := range []struct {
		name, method, path, body string
		hdr                      []string
		want                     int
	}{
		{"foreign host", "GET", "/api/targets", "", []string{"Host", "evil.example"}, 421},
		{"cross site", "POST", "/api/scans", `{"all":true}`, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"option as reference", "POST", "/api/targets", `{"ref":"--config=/x"}`, nil, 400},
		{"bad setting", "PUT", "/api/settings", `{"rescan_hours":"1"}`, nil, 400},
		{"unknown target", "GET", "/api/targets/99", "", nil, 404},
		{"bad filter", "GET", "/api/findings?sev=9", "", nil, 400},
	} {
		if w := call(h, c.method, c.path, c.body, c.hdr...); w.Code != c.want {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
	for _, p := range []string{"/api/findings?group=rule&sort=", "/api/findings?sort=", "/api/packages?sort="} {
		keys := []string{"rule", "sev", "signals", "pkg", "epss", "first_seen", "targets"}
		if p == "/api/findings?sort=" {
			keys = []string{"rule", "sev", "signals", "pkg", "installed", "epss", "target", "first_seen", "resolved_at"}
		} else if strings.Contains(p, "packages") {
			keys = []string{"name", "version", "eco", "layer", "target", "location", "licenses"}
		}
		for _, k := range keys {
			if w := call(h, "GET", p+k+"&dir=desc", ""); w.Code != 200 {
				t.Errorf("%s%s: %d %s", p, k, w.Code, w.Body)
			}
		}
		if w := call(h, "GET", p+"bogus", ""); w.Code != 400 {
			t.Errorf("%s: bad sort gives %d", p, w.Code)
		}
	}
	if csvSafe("=1+1") != "'=1+1" {
		t.Error("csvSafe")
	}
}

func TestNaturalCompare(t *testing.T) {
	s := []string{"1.10.0", "b", "1.9", "CVE-2026-111497", "A", "CVE-2026-9", "1.09", ""}
	slices.SortFunc(s, naturalCompare)
	if got := strings.Join(s, " "); got != " 1.09 1.9 1.10.0 A b CVE-2026-9 CVE-2026-111497" {
		t.Errorf("%q", got)
	}
}

const grypeSample = `{"matches":[{"vulnerability":{"id":"GHSA-1","severity":"Critical","fix":{"versions":["20.21.0","22.1.0"],"state":"fixed"}},
"relatedVulnerabilities":[{"id":"CVE-2026-1","description":"Bad thing. More text.","cvss":[{"version":"2.0","metrics":{"baseScore":10}},{"version":"3.1","metrics":{"baseScore":9.8}}]}],
"artifact":{"name":"node","version":"20.20.2","type":"binary","locations":[{"path":"/usr/local/bin/node","layerID":"b"}]}}]}`

func TestParseGrype(t *testing.T) {
	vs, err := parseGrype(strings.NewReader(grypeSample))
	if err != nil || len(vs) != 1 {
		t.Fatal(err, vs)
	}
	v := vs[0]
	if v.VulnerabilityID != "CVE-2026-1" || v.Title != "Bad thing" || v.FixedVersion != "20.21.0, 22.1.0" || v.CVSS["nvd"].V3Score != 9.8 || v.Layer.DiffID != "b" {
		t.Errorf("%+v", v)
	}
}

func TestKeepBinaries(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(d+"/in", []byte(`{"schema":{"version":"16"},"artifacts":[{"name":"bash","type":"deb","version":"5"},{"name":"php-cli","type":"binary","version":"8.4.1","x":1}],"artifactRelationships":[{"a":1}],"files":[1],"source":{"type":"image","metadata":{"imageID":"x","config":"PASSWORD=geheim","labels":{"a":"geheim"}}},"descriptor":{"name":"syft"}}`), 0o600)
	if err := keepBinaries(d+"/in", d+"/out", ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(d + "/out")
	if s := string(b); strings.Contains(s, "bash") || strings.Contains(s, "geheim") || !strings.Contains(s, `"imageID":"x"`) || !strings.Contains(s, `"x":1`) || !strings.Contains(s, `"schema"`) {
		t.Error(s)
	}
}

func TestLifecycle_Cycles(t *testing.T) {
	cs, err := parseCycles("x", strings.NewReader(`[{"cycle":"8.4","eol":"2028-12-31","latest":"8.4.28"},{"cycle":"20","eol":true},{"cycle":"3","eol":false,"latest":null}]`))
	if err != nil || cs[0].eol != "2028-12-31" || cs[1].eol != "1970-01-01" || cs[2].eol != "" {
		t.Fatal(err, cs)
	}
	have := map[string]bool{"8.4": true, "20": true, "11.8": true}
	for v, want := range map[string]string{"8.4.28": "8.4", "20.20.2": "20", "v20.1": "20", "1:11.8.2+maria~ubu2404": "11.8", "8.40.1": "", "x": ""} {
		if got := matchCycle(v, have); got != want {
			t.Errorf("%s: %q", v, got)
		}
	}
	if productOf("debian", "php", "8.2") != "" || productOf("binary", "php", "8.2") != "php" || productOf("python-pkg", "Django", "3") != "django" || productOf("debian", "postgresql-18", "18.1-1.pgdg13+1") != "postgresql" {
		t.Error("productOf")
	}
}

func TestParseName(t *testing.T) {
	for in, want := range map[string]imageName{
		"node:20":                   {"docker.io", "library/node", "20"},
		"axllent/mailpit":           {"docker.io", "axllent/mailpit", "latest"},
		"ghcr.io/org/app/x:1.2":     {"ghcr.io", "org/app/x", "1.2"},
		"reg.example:5000/a:b":      {"reg.example:5000", "a", "b"},
		"docker.io/library/nginx":   {"docker.io", "library/nginx", "latest"},
		"ghcr.io/a/b:1@sha256:0000": {"ghcr.io", "a/b", "1"},
	} {
		if got := parseName(in); got != want {
			t.Errorf("%s: %+v", in, got)
		}
	}
}

// The names of images that were built here must not go to Docker Hub.
func TestImageOrigin(t *testing.T) {
	im := func(created, tagged string) (x imageInspect) {
		x.RepoDigests, x.Created, x.Metadata.LastTagTime = []string{"a@sha256:1"}, created, tagged
		return
	}
	built, pulled := im("2026-12-11T10:36:43+01:00", "2026-12-11T09:36:44Z"), im("2026-04-22T07:17:36Z", "2026-11-16T06:48:05Z")
	for _, c := range []struct {
		name string
		im   imageInspect
		want string
	}{
		{"node:20", pulled, "registry"}, {"mpa-local:dev", pulled, "local"}, {"elb-bit/schulung:1", built, "local"}, {"axllent/mailpit:latest", pulled, "registry"},
		{"ghcr.io/org/private:1", built, "registry"}, {"untagged:abc", pulled, "unknown"}, {"x/y:1", imageInspect{}, "local"},
	} {
		if got := imageOrigin(c.name, c.im); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}

func TestCheckContainer(t *testing.T) {
	var c containerInspect
	if err := json.Unmarshal([]byte(`{"Id":"1","HostConfig":{"Privileged":true,"PidMode":"host","CapAdd":["CAP_SYS_ADMIN","CHOWN"],"SecurityOpt":["seccomp=unconfined"],
		"PortBindings":{"6379/tcp":[{"HostIp":"","HostPort":"6379"}],"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"80"}],"81/tcp":[{"HostIp":"::1","HostPort":"81"}],"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"443"},{"HostIp":"::","HostPort":"443"}]}},
		"Mounts":[{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/s","RW":false},{"Type":"bind","Source":"/run/podman/podman.sock"},{"Type":"bind","Source":"/etc/localtime","RW":false},{"Type":"volume","Source":"/var/lib/docker/volumes/x"},{"Type":"bind","Source":"/","RW":false}]}`), &c); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range containerReport(c).Findings {
		got = append(got, f.Rule+" "+f.Location+" "+string(rune('0'+f.Sev)))
	}
	want := "CTR-001 privileged 4|CTR-002 /var/run/docker.sock 4|CTR-002 /run/podman/podman.sock 4|CTR-003 / 4|CTR-004 pid 3|CTR-005 SYS_ADMIN 3|CTR-006 443 to 443/tcp 2|CTR-006 6379 to 6379/tcp 3|CTR-007 seccomp:unconfined 3"
	if strings.Join(got, "|") != want {
		t.Errorf("%s", strings.Join(got, "|"))
	}
	h := c.hash()
	if c.State.Status = "running"; c.hash() != h {
		t.Error("the state must not change the hash")
	}
	if slices.Reverse(c.Mounts); c.hash() != h {
		t.Error("the order of the mounts must not change the hash")
	}
}

// Environment variables, labels and commands must not leave the proxy.
func TestProxyRemovesSecrets(t *testing.T) {
	d := t.TempDir()
	l, err := net.Listen("unix", d+"/up.sock")
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	up := &http.Server{ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/gone/json") {
			w.WriteHeader(404)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/containers/json") {
			w.Write([]byte(`[{"Id":"abc","Names":["/x"],"Image":"i","Command":"run --password=hunter2","Labels":{"k":"hunter2","com.docker.compose.project":"shop"}}]`))
			return
		}
		w.Write([]byte(`{"Id":"abc","Name":"/x","Args":["hunter2"],"Config":{"Image":"i","Env":["PW=hunter2"],"Labels":{"a":"hunter2"}},"HostConfig":{"NetworkMode":"host"}}`))
	})}
	go up.Serve(l)
	defer up.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runSocketProxy(ctx, d+"/up.sock", d+"/ro.sock", "", 0o600)
	cl := http.Client{Transport: unixTransport(d + "/ro.sock")}
	for _, p := range []string{"/containers/json?all=1", "/v1.52/containers/abc/json"} {
		var r *http.Response
		for range 100 {
			if r, err = cl.Get("http://d" + p); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != 200 || strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), "abc") {
			t.Errorf("%s: %d %s", p, r.StatusCode, b)
		}
		if strings.HasSuffix(p, "all=1") && !strings.Contains(string(b), "shop") {
			t.Errorf("the project is not in the answer: %s", b)
		}
	}
	// The proxy must use its connection to Docker again, or it runs out of file descriptors.
	dc := NewDocker("unix://" + d + "/ro.sock")
	for range 20 {
		if _, err := dc.Inspect(ctx, "abc"); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n > 3 {
		t.Errorf("%d connections to Docker", n)
	}
	if _, err := dc.Inspect(ctx, "gone"); !errors.Is(err, errNotFound) {
		t.Error("a missing container must be an errNotFound:", err)
	}
}

// A failed inspect call must not mark containers as removed.
func TestIncompleteInventory(t *testing.T) {
	a, _ := testApp(t)
	code := 500
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_ping":
		case "/images/json":
			w.Write([]byte("[]"))
		case "/containers/json":
			w.Write([]byte(`[{"Id":"abc","Names":["/x"],"State":"running"}]`))
		default:
			w.WriteHeader(code)
		}
	}))
	defer s.Close()
	docker := "tcp://" + strings.TrimPrefix(s.URL, "http://")
	a.db.Exec("INSERT INTO targets(kind,name,first_seen,last_seen) VALUES('container','x',1,1)")
	present := func() (n int) { a.db.QueryRow("SELECT present FROM targets").Scan(&n); return }
	if err := localReport(t, a, docker); err != nil || a.dockerErr == "" || present() != 1 {
		t.Error("an error must keep the container", err, present())
	}
	code = 404
	if err := localReport(t, a, docker); err != nil || a.dockerErr != "" || present() != 0 {
		t.Error("a removed container must go away", err, present())
	}
}

func TestNextPage(t *testing.T) {
	for link, want := range map[string]string{
		"": "", `</v2/a/b/tags/list?last=x&n=1000>; rel="next"`: "/v2/a/b/tags/list?last=x&n=1000",
		`<https://evil.example/steal?last=x>; rel="next"`: "/v2/a/b/tags/list?last=x", `</v2/x?n=1>; rel="prev"`: "",
	} {
		if got := nextPage(link, "a/b"); got != want {
			t.Errorf("%q: %q", link, got)
		}
	}
}

func TestCredentials(t *testing.T) {
	a, h := testApp(t)
	m := t.TempDir()
	a.cfg.DockerConfig = m
	// user:mounted-secret, and an entry with a credential helper that has no password
	os.WriteFile(m+"/config.json", []byte(`{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjptb3VudGVkLXNlY3JldA=="},"helper.example.org":{}},"credsStore":"x"}`), 0o600)
	if err := a.saveCredential(credential{Host: "ghcr.io", User: "me", Password: "ghp_secret"}); err != nil {
		t.Fatal(err)
	}
	w := call(h, "GET", "/api/registries", "")
	if s := w.Body.String(); w.Code != 200 || strings.Contains(s, "secret") || !strings.Contains(s, `"docker.io"`) || !strings.Contains(s, `"ghcr.io"`) || strings.Contains(s, "helper") {
		t.Errorf("%d %s", w.Code, s)
	}
	b, _ := os.ReadFile(a.runner().dockerConfigDir() + "/config.json")
	if s := string(b); !strings.Contains(s, "https://index.docker.io/v1/") || !strings.Contains(s, "ghcr.io") || strings.Contains(s, "credsStore") {
		t.Error(s)
	}
	for _, f := range []string{a.runner().dockerConfigDir() + "/config.json", a.credentialsFile()} {
		if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	if w := call(h, "DELETE", "/api/registries/ghcr.io", ""); w.Code != 200 || a.credentialFor("ghcr.io") != nil || a.credentialFor("docker.io") == nil {
		t.Error("delete", w.Body)
	}
	for _, b := range []string{`{"host":"localhost","user":"a","password":"b"}`, `{"host":"a.b/c?d","user":"a","password":""}`, `{"host":"-x.y","user":"a","password":"b"}`} {
		if w := call(h, "POST", "/api/registries", b); w.Code != 400 {
			t.Errorf("%s: %d", b, w.Code)
		}
	}
}

func TestBasesAndCleanup(t *testing.T) {
	a, _ := testApp(t)
	for _, q := range []string{
		"INSERT INTO targets(id,kind,name,image_id,in_use,first_seen,last_seen,size,diff_ids) VALUES(1,'image','base:1','i1',0,1,1,10,'a'),(2,'image','app:1','i2',1,1,1,30,'a,b'),(3,'image','old:1','i3',0,1,1,60,'a,b,c,d'),(4,'image','old:2','i3',0,1,1,60,'a,b,c,d')",
		"INSERT INTO layers SELECT t.id,0,l.d,l.s,'','' FROM targets t,(SELECT 'a' d,10 s UNION SELECT 'b',20 UNION SELECT 'c',30 UNION SELECT 'd',5) l",
	} {
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	imgs, err := a.imageRows("")
	if err != nil {
		t.Fatal(err)
	}
	b := nearestBases(imgs)
	if b[2].name != "base:1" || b[3].name != "app:1" || b[1] != nil {
		t.Errorf("bases: %+v", b)
	}
	c, err := a.cleanup(imgs, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := c.(map[string]any)
	// Layers a and b stay, because app:1 uses them. Two tags of one image count once.
	if m["reclaimable"] != int64(35) || len(m["items"].([]map[string]any)) != 3 || m["items"].([]map[string]any)[0]["own"] != int64(35) {
		t.Errorf("%+v", m)
	}
	// An excluded image still keeps its layers on the disk.
	a.db.Exec("UPDATE targets SET enabled=0 WHERE id=2")
	if imgs, err = a.imageRows(""); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.cleanup(imgs, nearestBases(imgs), nil); c.(map[string]any)["reclaimable"] != int64(35) {
		t.Errorf("excluded: %+v", c)
	}
}

func TestMedian(t *testing.T) {
	if median(nil) != 0 || median([]float64{3, 1, 2}) != 2 || median([]float64{4, 1}) != 2.5 {
		t.Error("median")
	}
}

func TestSortTags(t *testing.T) {
	tags := []string{"1.9", "latest-arm64", "main", "1.10", "latest"}
	if sortTags(tags); strings.Join(tags, " ") != "latest 1.10 1.9 main latest-arm64" {
		t.Error(tags)
	}
}

func TestHideSecrets(t *testing.T) {
	got := hideSecrets(`RUN |2 NPM_TOKEN=abc V=1.2 /bin/sh -c x ENV DB_PASSWORD="a b" PATH=/bin`)
	if got != `RUN |2 NPM_TOKEN=*** V=1.2 /bin/sh -c x ENV DB_PASSWORD=*** PATH=/bin` {
		t.Error(got)
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1": "'=1", "a;=HYPERLINK(1)": "a;'=HYPERLINK(1)", "a; +1": "a; '+1", "1.2-3": "1.2-3", "/a=b": "/a=b"} {
		if got := csvSafe(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCrossSiteAndHealth(t *testing.T) {
	_, h := testApp(t)
	for site, code := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200, "none": 200, "": 200} {
		if w := call(h, "GET", "/api/settings", "", "Sec-Fetch-Site", site); w.Code != code {
			t.Errorf("%q: %d", site, w.Code)
		}
	}
	if w := call(h, "GET", "/healthz", "", "User", "", "Host", "anything"); w.Code != 200 {
		t.Error("healthz", w.Code)
	}
	if w := call(h, "GET", "/healthz", "", "RemoteAddr", "172.18.0.1:4000"); w.Code != 404 {
		t.Error("healthz from outside", w.Code)
	}
}

func TestRegistryImageIsolation(t *testing.T) {
	if s := strings.Join(registryArgs("x/y:1", []string{"vuln"}, "o"), " "); !strings.Contains(s, "--cache-backend memory") || !strings.HasSuffix(s, "--scanners vuln x/y:1") {
		t.Error(s)
	}
	src := filepath.Join(t.TempDir(), "in.json")
	os.WriteFile(src, []byte(`{"artifacts":[],"source":{"metadata":{"imageID":"sha256:other"}}}`), 0o600)
	if err := keepBinaries(src, src+".out", "sha256:1"); err == nil {
		t.Error("an SBOM of a different image must fail")
	}
	if err := keepBinaries(src, src+".out", "sha256:other"); err != nil {
		t.Error(err)
	}
	r, _ := http.NewRequest("GET", "http://registry.example/x", nil)
	if registryClient.CheckRedirect(r, nil) == nil {
		t.Error("a redirect to http must fail")
	}
}

func TestScanOfRemovedContainer(t *testing.T) {
	a, _ := testApp(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "[]") }))
	defer s.Close()
	if err := localReport(t, a, "tcp://"+strings.TrimPrefix(s.URL, "http://")); err != nil {
		t.Fatal(err)
	}
	a.db.Exec("INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'container','x',1,1)")
	a.queueOne(1, "manual", "")
	a.runNext(context.Background())
	var status, lastError string
	if err := a.db.QueryRow("SELECT s.status,t.last_error FROM scans s JOIN targets t ON t.id=s.target_id").Scan(&status, &lastError); err != nil || status != "canceled" || lastError != "" {
		t.Error(err, status, lastError)
	}
}

func TestNewerTags(t *testing.T) {
	node := map[string]string{"20": "2026-04-30", "22": "2027-04-30", "23": "2025-06-01", "24": "2028-04-30", "26": "2029-04-30", "28": ""}
	for _, c := range []struct {
		cur, tags string
		eol       map[string]string
		want      string
	}{
		{"20", "18 20 22 23 24 26 28 24-slim 22.1 latest", node, "28 26 24"},
		{"20-slim", "24 24-slim 26-alpine 22-slim", node, "24-slim 22-slim"},
		{"20.1.0", "20.2.0 24.1.0 24.10.0 24.9.0", node, "24.10.0"},
		{"v1.58.0-noble", "v1.60.0-noble v1.9.0-noble v1.66.0-jammy v1.65.0-noble", nil, "v1.65.0-noble"},
		{"3.20", "3.22 20240329 3.21", nil, "3.22"},
		{"3", "20240329 4", nil, "4"},
		{"latest", "1 2", nil, ""}, {"26", "20 26", node, ""},
	} {
		if got := strings.Join(newerTags(c.cur, strings.Fields(c.tags), c.eol, "2026-12-23"), " "); got != c.want {
			t.Errorf("%s: got %q, want %q", c.cur, got, c.want)
		}
	}
	if withNewTag("ghcr.io:443/a/b:1", "2") != "ghcr.io:443/a/b:2" || withNewTag("node:20", "24") != "node:24" {
		t.Error("withNewTag")
	}
}

func TestConnectContainer(t *testing.T) {
	imgs := []imageTarget{{Name: "untagged:old", ImageID: "old"}, {Name: "redis:alpine", ImageID: "new"}, {Name: "app:1", ImageID: "app"}, {Name: "app:latest", ImageID: "app"}}
	for _, c := range []struct {
		id, ref         string
		running         bool
		project         string
		image, wantedIs string
	}{
		{"old", "redis:alpine", true, "", "untagged:old", "redis:alpine"},
		{"old", "redis:alpine", false, "shop", "untagged:old", "redis:alpine"},
		{"old", "redis:alpine", false, "", "untagged:old", ""},
		{"app", "app", true, "", "app:latest", ""},
		{"old", "docker.io/library/redis:alpine", true, "", "untagged:old", "redis:alpine"},
		{"old", "redis:alpine@sha256:1", true, "", "untagged:old", ""},
	} {
		x := containerTarget{Running: c.running, Project: c.project}
		x.connect(dockerContainer{ImageID: c.id}, c.ref, imgs)
		if x.ImageName != c.image || x.Wanted != c.wantedIs {
			t.Errorf("%+v: %+v", c, x)
		}
	}
}

func TestUpgradesAndGraph(t *testing.T) {
	a, h := testApp(t)
	for _, q := range []string{
		"INSERT INTO targets(id,kind,name,in_use,eol,first_seen,last_seen,origin) VALUES(1,'image','node:20',1,1,1,1,'registry'),(2,'image','x:1',0,1,1,1,'registry'),(3,'image','me/app:1',1,1,1,1,'local')",
		"INSERT INTO rules(id,class,kev) VALUES('CVE-1','vuln',1),('CVE-2','vuln',0),('DS-1','misconfig',0)",
		"INSERT INTO findings(target_id,fp,class,rule,pkg,eco,sev,first_seen,last_seen) VALUES(1,'a','vuln','CVE-1','ssl','debian',4,1,1),(1,'b','vuln','CVE-2','zlib','debian',2,1,1),(1,'c','misconfig','DS-1','','dockerfile',1,1,1)",
	} {
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	a.saveUpgrades(1, "node:20", []string{"24", "22"}, now())
	a.saveUpgrades(2, "x:1", []string{"2"}, now())
	a.saveUpgrades(3, "me/app:1", []string{"2"}, now()) // Built here: it must stay private.
	for range 2 {                                       // The second call must not queue again.
		if err := a.queueUpgrades(); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if a.db.QueryRow("SELECT COUNT(*) FROM scans").Scan(&n); n != 2 {
		t.Errorf("%d scans, but only node:24 and node:22 are for an image in use", n)
	}
	if w := call(h, "GET", "/api/targets", ""); strings.Contains(w.Body.String(), "node:24") {
		t.Error("a candidate must not be in the inventory")
	}
	if w := call(h, "GET", "/api/actions?scope=in_use", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"node:24"`) || strings.Contains(w.Body.String(), `"x:2"`) {
		t.Error(w.Code, w.Body)
	}
	if w := call(h, "POST", "/api/upgrades", `{"target":2}`); w.Code != 200 || !strings.Contains(w.Body.String(), "1") {
		t.Error(w.Code, w.Body)
	}
	if s := call(h, "GET", "/api/graph?scope=in_use", "").Body.String(); !strings.Contains(s, "CVE-1") || strings.Contains(s, "CVE-2") {
		t.Error("urgent paths:", s)
	}
	if s := call(h, "GET", "/api/graph?cve=CVE-2", "").Body.String(); !strings.Contains(s, "zlib") || strings.Contains(s, "CVE-1") {
		t.Error("paths to one CVE:", s)
	}
	if s := call(h, "GET", "/api/graph?pkg=ssl&eco=debian", "").Body.String(); !strings.Contains(s, "CVE-1") || strings.Contains(s, "zlib") {
		t.Error("paths to one package:", s)
	}
	var ps []map[string]any
	json.Unmarshal(call(h, "GET", "/api/graph/1", "").Body.Bytes(), &ps)
	// The page of a candidate shows its findings and packages, but the full list does not.
	var c int
	a.db.QueryRow("SELECT id FROM targets WHERE name='node:24'").Scan(&c)
	a.db.Exec("INSERT INTO findings(target_id,fp,class,rule,pkg,sev,first_seen,last_seen) VALUES(?,'a','vuln','CVE-1','candpkg',4,1,1)", c)
	a.db.Exec("INSERT INTO packages VALUES(?,'candpkg','1','debian','','','','')", c)
	for _, p := range []string{"findings", "findings.csv", "packages"} {
		one, every := call(h, "GET", fmt.Sprintf("/api/%s?target=%d", p, c), "").Body.String(), call(h, "GET", "/api/"+p, "").Body.String()
		if !strings.Contains(one, "candpkg") || strings.Contains(every, "candpkg") {
			t.Errorf("%s: %s / %s", p, one, every)
		}
	}
	if len(ps) != 3 || ps[0]["pkg"] != "ssl" || ps[0]["urgent"] != 1.0 {
		t.Errorf("%+v", ps)
	}
}

func TestPossibleHost(t *testing.T) {
	for h, want := range map[string]bool{"sail-8.5": false, "ghcr.io": true, "docker.io": true, "10.0.0.5:5000": true, "localhost:5000": true, "a.b:443": true} {
		if possibleHost(h) != want {
			t.Error(h)
		}
	}
}

func TestBackupAndRestore(t *testing.T) {
	a, h := testApp(t)
	d := a.cfg.DataDir
	a.cfg.BackupDir = d + "/backup"
	os.MkdirAll(d+"/tmp", 0o700)
	os.MkdirAll(d+"/reports", 0o700)
	restarts := 0
	restore := func(args ...string) (string, error) {
		var out strings.Builder
		err := restoreCommand(a.cfg, args, &out, func() bool { restarts++; return true })
		return out.String(), err
	}
	a.db.Exec("INSERT INTO ignores(rule,reason,created_at) VALUES('CVE-1','accepted',1)")
	a.setSetting("backup_error", "an old error") // The first backup contains it.
	a.cfg.BackupSocket = d + "/keeper.sock"
	if w := call(h, "POST", "/api/backups", ""); w.Code != 500 {
		t.Error("a backup without the keeper must fail:", w.Code)
	}
	if p, err := a.problems(0); err != nil || len(p) == 0 || !strings.Contains(p[len(p)-1].Text, "no backup") {
		t.Error("missing folder:", p, err)
	}
	os.MkdirAll(a.cfg.BackupDir, 0o700)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runBackupKeeper(ctx, a.cfg.BackupDir, a.cfg.BackupSocket)
	for range 100 {
		if _, err := os.Stat(a.cfg.BackupSocket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if st, _ := os.Stat(a.cfg.BackupDir); st.Mode().Perm() != 0o755 {
		t.Error("a build must be able to list the folder:", st.Mode())
	}
	a.dailyBackup()
	a.dailyBackup() // Only one backup each day.
	all, err := a.backups()
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
	if p, _ := a.problems(0); slices.ContainsFunc(p, func(x problem) bool { return strings.Contains(x.Text, "backup") }) {
		t.Error("problem after a good backup:", p)
	}
	st, _ := os.Stat(a.cfg.BackupDir + "/" + all[0].Name)
	if st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	a.db.Exec("DELETE FROM ignores")
	os.Symlink("t.db", d+"/bilgewatch.db") // The name in the program.
	for _, n := range []string{"../../t.db", "x", "", "bilgewatch-20200101-000000.db.gz"} {
		if _, err := restore(n); err == nil {
			t.Errorf("%q must fail", n)
		}
	}
	os.WriteFile(a.cfg.BackupDir+"/bilgewatch-20200102-000000.db.gz", []byte("no gzip"), 0o600)
	if _, err := restore("bilgewatch-20200102-000000.db.gz"); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Error("damaged file:", err)
	}
	if out, err := restore(); err != nil || !strings.Contains(out, all[0].Name) || restarts != 0 {
		t.Error("list:", out, err, restarts)
	}
	// The restore file must not exist before the present state is safe. A crash would apply it.
	early, keeper := false, a.cfg.BackupSocket
	a.cfg.BackupSocket = d + "/full.sock"
	l, err := net.Listen("unix", a.cfg.BackupSocket)
	if err != nil {
		t.Fatal(err)
	}
	full := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := os.Stat(restoreFile(d))
		early = err == nil
		http.Error(w, "the disk is full", 500)
	})}
	go full.Serve(l)
	defer full.Close()
	if _, err := restore(all[0].Name); err == nil || !strings.Contains(err.Error(), "disk is full") || restarts != 0 {
		t.Error("restore without a backup of the present state:", err, restarts)
	}
	if _, err := os.Stat(restoreFile(d)); early || err == nil {
		t.Error("the restore file came too early, or it stayed after the error:", early, err)
	}
	a.cfg.BackupSocket = keeper
	time.Sleep(1100 * time.Millisecond) // The name of a backup has seconds.
	a.audit("nico", "After the backup", "x")
	if _, err := restore("backup/" + all[0].Name); err != nil || restarts != 1 {
		t.Fatal(err, restarts)
	}
	a.db.Close()
	os.WriteFile(d+"/reports/1.json.gz", nil, 0o600)
	if err := applyRestore(d, d+"/t.db"); err != nil {
		t.Fatal(err)
	}
	db, err := openDB(d + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var reason, eng string
	if err := db.QueryRow("SELECT reason,(SELECT value FROM settings WHERE key='engine') FROM ignores").Scan(&reason, &eng); err != nil || reason != "accepted" || eng != "restore" {
		t.Error(err, reason, eng)
	}
	var kept, restored int
	if err := db.QueryRow("SELECT COUNT(CASE WHEN action='After the backup' THEN 1 END),COUNT(CASE WHEN action='Backup restored' AND detail=? THEN 1 END) FROM audit", all[0].Name).Scan(&kept, &restored); err != nil || kept != 1 || restored != 1 {
		t.Error("a restore must keep the audit log:", err, kept, restored)
	}
	var old string
	if db.QueryRow("SELECT value FROM settings WHERE key='backup_error'").Scan(&old); old != "" {
		t.Error("an old backup error came back:", old)
	}
	if _, err := os.Stat(d + "/reports/1.json.gz"); err == nil {
		t.Error("an old report must go away")
	}
	if _, err := os.Stat(restoreFile(d)); err == nil {
		t.Error("the restore must run one time only")
	}
}

func TestProblems(t *testing.T) {
	a, _ := testApp(t)
	a.cfg.BackupDir = "off"
	a.db.Exec("INSERT INTO targets(kind,name,first_seen,last_seen,last_scan_at,last_error) VALUES('image','old',1,1,?,''),('image','ok',1,1,?,''),('image','bad',1,1,?,'x'),('image','new',1,1,0,'')", now()-5*86400, now(), now())
	text := func(db int64) string {
		p, err := a.problems(db)
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, x := range p {
			s = append(s, x.Text)
		}
		return strings.Join(s, "|")
	}
	s := text(now() - 6*86400)
	if strings.Contains(s, "rescan") {
		t.Error("an old scan alone is not a late rescan:", s)
	}
	for _, want := range []string{"1 target has a failed", "data is 6 days old"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q is not in %q", want, s)
		}
	}
	last := func(ago int64) { a.setSetting("last_full_run", strconv.FormatInt(now()-ago, 10)) }
	last(3600)
	if s := text(0); strings.Contains(s, "rescan") {
		t.Error("the last full run was one hour ago:", s)
	}
	last(3 * 86400)
	a.db.Exec("INSERT INTO scans(target_id,status,trigger,queued_at) VALUES(1,'queued','x',?),(2,'queued','x',?),(3,'failed','x',1)", now()-2*86400, now())
	if s := text(0); !strings.Contains(s, "rescan is late") || !strings.Contains(s, "1 of its scans") {
		t.Error("a schedule that stopped:", s)
	}
	a.recoverScans()
	if s := text(0); strings.Contains(s, "of its scans") {
		t.Error("the time before the start does not count:", s)
	}
	a.setSetting("rescan_hours", "0")
	if s := text(now() - 6*86400); strings.Contains(s, "rescan") || strings.Contains(s, "days old") {
		t.Error("without a schedule, old scans are normal:", s)
	}
}

func TestComposeLabels(t *testing.T) {
	real := composeLabels{"shop", "web", "/srv/shop"}
	for _, c := range []struct{ container, image, want composeLabels }{
		{real, composeLabels{}, real},
		{real, composeLabels{Project: "shop", Service: "web"}, real},
		{composeLabels{Project: "shop", Service: "web"}, composeLabels{Project: "shop", Service: "web"}, composeLabels{}}, // docker run of a built image
		{real, real, composeLabels{}}, // An image with a fake directory.
	} {
		if got := (dockerContainer{Labels: c.container}).compose(c.image); got != c.want {
			t.Errorf("%+v: %+v", c, got)
		}
	}
}

func TestLifecyclesChanged(t *testing.T) {
	old := []map[string]any{{"product": "php", "cycle": "8.4", "eol": "2028-12-31"}}
	if lifecyclesChanged(old, []cycle{{"php", "8.4", "2028-12-31", "8.4.9"}}) || !lifecyclesChanged(old, []cycle{{"php", "8.4", "2029-12-31", ""}}) || !lifecyclesChanged(nil, []cycle{{"php", "8.4", "", ""}}) {
		t.Error("lifecyclesChanged")
	}
}

func TestOutdatedBackups(t *testing.T) {
	var all []backupFile
	add := func(day, n int) {
		for i := range n {
			all = append(all, backupFile{Name: fmt.Sprintf("bilgewatch-202612%02d-%02d0000.db.gz", day, 20-i)})
		}
	}
	add(30, 7)
	add(29, 3)
	for d := 28; d > 14; d-- {
		add(d, 1)
	}
	got := strings.Join(outdated(all), " ")
	want := []string{"1230-15", "1230-14", "1229-19", "1229-18", "1216-20", "1215-20"}
	if len(strings.Fields(got)) != len(want) {
		t.Error(got)
	}
	for _, w := range want {
		if !strings.Contains(got, "2026"+w) {
			t.Errorf("%s stays: %s", w, got)
		}
	}
}

func TestKeepDoesNotReplace(t *testing.T) {
	d, now := t.TempDir(), time.Now()
	if _, err := keep(d, strings.NewReader("a"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := keep(d, strings.NewReader("b"), now); err == nil {
		t.Error("the second backup replaced the first one")
	}
	all, _ := listBackups(d)
	if b, _ := os.ReadFile(d + "/" + all[0].Name); len(all) != 1 || string(b) != "a" {
		t.Error(all, string(b))
	}
}

func TestFailedScanIsNotRepeated(t *testing.T) {
	a, _ := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,image_id,scanned_image_id,tried_image_id,sbom_id,last_scan_at,first_seen,last_seen,in_use) VALUES(1,'image','x','new','old','old','new',1,1,1,1)")
	scans := func() (n int) { a.db.QueryRow("SELECT COUNT(*) FROM scans").Scan(&n); return }
	a.queueNew()
	a.runNext(context.Background()) // This fails, because there is no Trivy in the test.
	var status string
	if a.db.QueryRow("SELECT status FROM scans").Scan(&status); status != "failed" {
		t.Fatal(status)
	}
	if a.queueNew(); scans() != 1 {
		t.Error("the same image must not go into the queue again")
	}
	a.db.Exec("UPDATE targets SET image_id='newer'")
	if a.queueNew(); scans() != 1 {
		t.Error("without the list of the agent, a scan is not possible")
	}
	a.db.Exec("UPDATE targets SET sbom_id=image_id")
	if a.queueNew(); scans() != 2 {
		t.Error("a different image needs a scan")
	}
}

// The labels of a container count only if its image is known. Else a deleted image could set them.
func TestLabelsOfUnknownImage(t *testing.T) {
	images := "[]"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/images/json":
			io.WriteString(w, images)
		case "/containers/json":
			io.WriteString(w, `[{"Id":"abc","Names":["/x"],"ImageID":"sha256:1","State":"exited","Labels":{"com.docker.compose.project":"p","com.docker.compose.project.working_dir":"/srv/p"}}]`)
		default:
			io.WriteString(w, `{"Id":"abc","Name":"/x"}`)
		}
	}))
	defer s.Close()
	d := NewDocker("tcp://" + strings.TrimPrefix(s.URL, "http://"))
	for _, want := range []string{"", "/srv/p"} {
		inv, err := d.Inventory(context.Background())
		if err != nil || len(inv.Containers) != 1 || inv.Containers[0].Workdir != want {
			t.Errorf("want %q: %+v %v", want, inv, err)
		}
		images = `[{"Id":"sha256:1"}]`
	}
}

func TestGraphIsComplete(t *testing.T) {
	a, h := testApp(t)
	for _, q := range []string{
		"INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'image','a',1,1),(2,'image','b',1,1)",
		"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<3000) INSERT INTO rules(id,class) SELECT 'CVE-'||i,'vuln' FROM n",
		"INSERT INTO findings(target_id,fp,class,rule,pkg,eco,sev,first_seen,last_seen) SELECT t.id,r.id,'vuln',r.id,'chrome','binary',3,1,1 FROM rules r,targets t",
	} {
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var got []any
	json.Unmarshal(call(h, "GET", "/api/graph?pkg=chrome&eco=binary", "").Body.Bytes(), &got)
	if len(got) != 6000 {
		t.Errorf("%d of 6000 paths", len(got))
	}
}

// Without a setting, automatic scans include only targets in use. The setting can change this.
func TestDefaultScanScope(t *testing.T) {
	a, h := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,in_use,first_seen,last_seen) VALUES(1,'image','used',1,1,1),(2,'image','unused',0,1,1)")
	for want := range 2 {
		if err := a.queueNew(); err != nil {
			t.Fatal(err)
		}
		var n int
		if a.db.QueryRow("SELECT COUNT(*) FROM scans WHERE target_id=2").Scan(&n); n != want {
			t.Errorf("%d scans of the unused image, want %d", n, want)
		}
		if w := call(h, "PUT", "/api/settings", `{"scan_scope":"all"}`); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestKEVSecondAddress(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/refused":
			w.WriteHeader(403)
		case "/empty":
			io.WriteString(w, `{"vulnerabilities":[]}`)
		default:
			io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-1","dateAdded":"2026-01-01"}]}`)
		}
	}))
	defer s.Close()
	k, err := fetchKEV(context.Background(), []string{s.URL + "/refused", s.URL + "/empty", s.URL + "/copy"})
	if err != nil || len(k.Vulnerabilities) != 1 || k.Vulnerabilities[0].CveID != "CVE-1" {
		t.Error(k, err)
	}
	if _, err := fetchKEV(context.Background(), []string{s.URL + "/refused", s.URL + "/empty"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Error("all addresses failed:", err)
	}
}

func TestMergeSBOM(t *testing.T) {
	out, err := mergeCycloneDX([]byte(`{"bomFormat":"CycloneDX","metadata":{"timestamp":"t","component":{"bom-ref":"root","name":"img"},"tools":{"components":[{"name":"trivy"}]}},
		"components":[{"bom-ref":"a","purl":"pkg:deb/a@1"},{"bom-ref":"os"}],"dependencies":[{"ref":"root","dependsOn":["a"]},{"ref":"a"}],"vulnerabilities":[{"id":"CVE-1"}]}`),
		[]byte(`{"metadata":{"component":{"bom-ref":"x"},"tools":{"components":[{"name":"syft"}]}},"components":[{"bom-ref":"n","purl":"pkg:generic/node@20"},{"bom-ref":"dup","purl":"pkg:deb/a@1"},{"bom-ref":"os2","type":"operating-system"},{"bom-ref":"nopurl"}]}`))
	want := `{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","purl":"pkg:deb/a@1"},{"bom-ref":"os"},{"bom-ref":"n","purl":"pkg:generic/node@20"},{"bom-ref":"nopurl"}],` +
		`"dependencies":[{"ref":"root","dependsOn":["a","n","nopurl"]},{"ref":"a","dependsOn":[]},{"ref":"n","dependsOn":[]},{"ref":"nopurl","dependsOn":[]}],` +
		`"metadata":{"component":{"bom-ref":"root","name":"img"},"timestamp":"t","tools":{"components":[{"name":"trivy"},{"name":"syft"}]}}}`
	if err != nil || string(out) != want {
		t.Errorf("%v\n%s\n%s", err, out, want)
	}
	if out, err := mergeCycloneDX([]byte(`{"a":1,"vulnerabilities":[]}`), nil); err != nil || string(out) != `{"a":1}` {
		t.Error(string(out), err)
	}
	out, err = mergeSPDX([]byte(`{"creationInfo":{"creators":["Tool: trivy"]},"packages":[{"SPDXID":"img"},{"SPDXID":"a","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/a@1"}]}],
		"relationships":[{"spdxElementId":"DOC","relatedSpdxElement":"img","relationshipType":"DESCRIBES"}]}`),
		[]byte(`{"creationInfo":{"creators":["Tool: syft"]},"packages":[{"SPDXID":"n","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:generic/node@20"}]},{"SPDXID":"dup","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/a@1"}]},{"SPDXID":"x"}],
		"relationships":[{"spdxElementId":"DOC","relatedSpdxElement":"x","relationshipType":"DESCRIBES"}]}`))
	var d struct {
		Packages      []struct{ SPDXID string }
		Relationships []map[string]string
		CreationInfo  struct{ Creators []string }
	}
	if err == nil {
		err = json.Unmarshal(out, &d)
	}
	if err != nil || len(d.Packages) != 3 || d.Packages[2].SPDXID != "n" || len(d.Relationships) != 2 || d.Relationships[1]["spdxElementId"] != "img" || d.Relationships[1]["relatedSpdxElement"] != "n" || len(d.CreationInfo.Creators) != 2 {
		t.Errorf("%v %+v", err, d)
	}
	out, err = mergeSPDX([]byte(`{"packages":[{"SPDXID":"a","externalRefs":[{"referenceType":"purl","referenceLocator":"p"},{"referenceType":"advisory","referenceLocator":""}]},{"SPDXID":"b","externalRefs":[{"referenceType":"advisory"}]}]}`), nil)
	if want := `{"packages":[{"SPDXID":"a","externalRefs":[{"referenceType":"purl","referenceLocator":"p"}]},{"SPDXID":"b"}]}`; err != nil || string(out) != want {
		t.Errorf("%v %s", err, out)
	}
	if _, err := mergeSPDX([]byte(`{}`), []byte(`{}`)); err == nil {
		t.Error("a document without a root is not valid")
	}
}

// An SBOM without the programs that the page shows would be wrong. The user gets a message.
func TestSBOMErrors(t *testing.T) {
	_, h := testApp(t)
	if w := call(h, "GET", "/api/targets/1/sbom?format=x", ""); w.Code != 400 {
		t.Error(w.Code, w.Body)
	}
}

// The target of a redirect must not ask for the login of the registry.
func TestRegistryRedirect(t *testing.T) {
	var asked atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			asked.Add(1)
			io.WriteString(w, `{"token":"x"}`)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+r.Host+`/token"`)
		w.WriteHeader(401)
	}))
	defer other.Close()
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer registry.Close()
	before := registryClient.Transport
	registryClient.Transport = registry.Client().Transport // All test servers have the same certificate.
	defer func() { registryClient.Transport = before }()
	c := &credential{User: "u", Password: "p"}
	host := strings.TrimPrefix(registry.URL, "https://")
	if _, err := registryCall(t.Context(), "GET", host, "/v2/", "", c); !errors.Is(err, errNoAccess) || asked.Load() != 0 {
		t.Error("a redirect got the login:", err, asked.Load())
	}
	// The registry itself can ask for it.
	r, err := registryCall(t.Context(), "GET", strings.TrimPrefix(other.URL, "https://"), "/v2/", "", c)
	if err != nil || asked.Load() != 1 {
		t.Fatal(err, asked.Load())
	}
	r.Body.Close()
}
