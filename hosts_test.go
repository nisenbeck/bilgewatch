package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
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

func archive(entries ...any) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	t := tar.NewWriter(z)
	for _, e := range entries {
		h, text := e.(tar.Header), ""
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		text, h.Linkname = h.Linkname, map[bool]string{true: h.Linkname}[h.Typeflag != tar.TypeReg]
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(text))
		}
		t.WriteHeader(&h)
		if h.Typeflag == tar.TypeReg {
			t.Write([]byte(text))
		}
	}
	t.Close()
	z.Close()
	return b.Bytes()
}

// entry has the text in the field Linkname, so that a test fits in one line.
func entry(name, text string) tar.Header { return tar.Header{Name: name, Linkname: text} }

func goodList(status string) []byte {
	return archive(entry("etc/os-release", osRelease), entry("etc/debian_version", "13.1\n"), entry("var/lib/dpkg/status", status))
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
	x.a.readSpool()
}

func (x *agentTest) admin(method, path, body string, code int) string {
	x.Helper()
	w := call(x.h, method, path, body, "X-Forwarded-User", "nico")
	if w.Code != code {
		x.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return w.Body.String()
}

func (x *agentTest) code() string {
	x.Helper()
	m := regexp.MustCompile(`install https://agents.example.org ([A-Z0-9]{26})"`).FindStringSubmatch(x.admin("POST", "/api/hosts/codes", "", 200))
	if m == nil {
		x.Fatal("no code")
	}
	return m[1]
}

func (x *agentTest) enroll(token, ip, name string) {
	x.Helper()
	x.send("/v1/enroll", goodList(dpkg), 200, "Authorization", "Bearer "+token, "X-Enroll-Code", x.code(), "X-Real-IP", ip, "X-Agent-Hostname", name, "X-Agent-Kernel", "6.12.1")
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
	root, kernel, err := x.a.hostRoot(1, t.TempDir())
	if b, _ := os.ReadFile(root + "/var/lib/dpkg/status"); err != nil || string(b) != dpkg || kernel != "6.12.1" {
		t.Error(err, kernel, string(b))
	}

	// The same list again starts no scan, and a different list starts one.
	x.a.db.Exec("UPDATE scans SET status='done'")
	x.ingest.last = map[string]time.Time{}
	kern := append(slices.Clone(auth), "X-Agent-Kernel", "6.12.1")
	x.send("/v1/report", goodList(dpkg), 200, kern...)
	x.send("/v1/report", goodList(dpkg), 429, kern...)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE status='queued'"); n != 0 {
		t.Error("the list is the same, but there is a scan")
	}
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg+"Package: new\nVersion: 1\n"), 200, kern...)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE trigger='new package list'"); n != 1 {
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
	if err := x.a.discover(t.Context()); err == nil || x.count("SELECT present FROM targets WHERE host_id=1") != 1 {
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
		return []string{"X-Enroll-Code", c, "Authorization", "Bearer " + token, "X-Agent-Hostname", "a<b>\x01c", "X-Real-IP", "192.0.2.7"}
	}
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(strings.Repeat("A", 26), tokenA)...)
	x.send("/v1/enroll", goodList(dpkg), 401, hdr(code, "short")...)
	x.send("/v1/enroll", []byte("no archive"), 400, hdr(code, tokenA)...)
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

func TestListOnlyHasKnownFiles(t *testing.T) {
	good := []any{entry("etc/os-release", osRelease), entry("var/lib/dpkg/status", dpkg)}
	if _, err := readList(bytes.NewReader(archive(good...))); err != nil {
		t.Error(err)
	}
	for name, e := range map[string]tar.Header{
		"path":      entry("../../etc/passwd", "x"),
		"absolute":  entry("/etc/os-release", "x"),
		"other":     entry("etc/shadow", "x"),
		"twice":     entry("etc/os-release", "x"),
		"too large": entry("etc/debian_version", strings.Repeat("1", 2000)),
		"link":      {Name: "etc/debian_version", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"},
		"folder":    {Name: "etc/debian_version", Typeflag: tar.TypeDir},
	} {
		if _, err := readList(bytes.NewReader(archive(append(slices.Clone(good), e)...))); err == nil {
			t.Error(name)
		}
	}
	if _, err := readList(bytes.NewReader(archive(good[0]))); err == nil {
		t.Error("the list of packages is missing")
	}
	// 200 MB of zeros are small in the archive. The reader must stop.
	if _, err := readList(bytes.NewReader(archive(entry("var/lib/dpkg/status", string(make([]byte, 200<<20)))))); err == nil {
		t.Error("archive bomb")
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
	b, _ = json.Marshal(agentReport{Code: "x", Token: hashOf(tokenB), Files: map[string][]byte{"etc/os-release": []byte("x"), "var/lib/dpkg/status": []byte("x")}})
	os.WriteFile(in+"/enroll-abc.json", b, 0o600) // This code does not exist.
	os.WriteFile(in+"/report-1a.json", b, 0o600)  // No number.
	os.WriteFile(in+"/refused-1.json", b, 0o600)  // The token of a different host.
	done := make(chan bool)
	go func() { x.a.readSpool(); close(done) }()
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
	if b, _ := os.ReadFile(x.a.hostFile(1)); !strings.Contains(string(b), hashOf(tokenA)) || strings.Contains(string(b), "evil") {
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
