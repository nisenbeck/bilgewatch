package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBadVersions(t *testing.T) {
	for _, c := range []struct {
		entry, version string
		want           bool
	}{
		{`{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}`, "1.0.0", true},
		{`{"versions":["1.2.3"]}`, "1.2.3", true}, {`{"versions":["1.2.3"]}`, "1.2.4", false}, {`{"versions":["v1.2.3"]}`, "v1.2.3", true},
		{`{"ranges":[{"type":"SEMVER","events":[{"introduced":"1.10.0"},{"fixed":"1.12.0"}]}]}`, "1.9.0", false},
		{`{"ranges":[{"type":"SEMVER","events":[{"introduced":"1.10.0"},{"fixed":"1.12.0"}]}]}`, "1.11.0", true},
		{`{"ranges":[{"type":"SEMVER","events":[{"introduced":"1.10.0"},{"fixed":"1.12.0"}]}]}`, "1.12.0", false},
		{`{"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]}]}`, "2.1.0", true},
		{`{"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]}]}`, "2.1.1", false},
		{`{"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}`, "1.0.0", false},
	} {
		var e osvEntry
		if err := json.Unmarshal([]byte(`{"id":"MAL-2026-1","affected":[`+c.entry+`]}`), &e); err != nil {
			t.Fatal(err)
		}
		if got := e.list()[0].bad.has(c.version); got != c.want {
			t.Errorf("%s %s: %v", c.entry, c.version, got)
		}
	}
}

// The first update loads all data. The next one loads only the changes, and it scans the targets again.
func TestMalware(t *testing.T) {
	a, _ := testApp(t)
	entry := func(id, eco, name, version, more string) string {
		return fmt.Sprintf(`{"id":%q,"affected":[{"package":{"ecosystem":%q,"name":%q},"versions":[%q]}]%s}`, id, eco, name, version, more)
	}
	zips, single := 0, map[string]string{"/npm/MAL-2026-2.json": entry("MAL-2026-2", "npm", "left", "2.0.0", ""), "/PyPI/MAL-2026-3.json": entry("MAL-2026-3", "PyPI", "My.Tool", "1.0", `,"withdrawn":"2026-02-02T00:00:00Z"`)}
	changes := "2026-01-01T00:00:00.5Z,npm/MAL-2026-1\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/modified_id.csv":
			io.WriteString(w, changes)
		case strings.HasSuffix(r.URL.Path, "/all.zip"):
			zips++
			var b bytes.Buffer
			z := zip.NewWriter(&b)
			add := func(n, s string) { f, _ := z.Create(n); io.WriteString(f, s) }
			add("GHSA-1.json", "not a malicious package")
			if r.URL.Path == "/PyPI/all.zip" {
				add("MAL-2026-3.json", entry("MAL-2026-3", "PyPI", "My.Tool", "1.0", ""))
			}
			z.Close()
			w.Write(b.Bytes())
		case single[r.URL.Path] != "":
			io.WriteString(w, single[r.URL.Path])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := osvURL
	osvURL = srv.URL + "/"
	defer func() { osvURL = old }()
	for _, q := range []string{
		"INSERT INTO targets(id,kind,name,first_seen,last_seen,last_scan_at) VALUES(1,'image','app',1,1,1),(2,'image','clean',1,1,1)",
		"INSERT INTO packages(target_id,name,version,eco,location,licenses,layer,src) VALUES(1,'left','2.0.0','node-pkg','app/node_modules/left/package.json','','',''),(1,'my_tool','1.0','python-pkg','','','',''),(2,'left','1.0.0','npm','','','','')",
	} {
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(a.cfg.DataDir, "tmp"), 0o700)
	update := func() (queued int64) {
		t.Helper()
		a.db.Exec("DELETE FROM scans")
		if err := a.updateMalware(t.Context()); err != nil {
			t.Fatal(err)
		}
		n, err := row(a.db, "SELECT COUNT(*) n FROM scans WHERE target_id=1")
		if err != nil {
			t.Fatal(err)
		}
		all, _ := row(a.db, "SELECT COUNT(*) n FROM scans")
		if all["n"] != n["n"] {
			t.Error("a scan of a clean target")
		}
		return n["n"].(int64)
	}
	if n := update(); n != 1 || zips != 8 {
		t.Error("first update:", n, zips)
	}
	find := func(p Package) string {
		fs, err := a.findMalware([]Package{p})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) == 0 {
			return ""
		}
		return fs[0].Rule
	}
	if r := find(Package{Name: "my-tool", Version: "1.0", Eco: "pip"}); r != "MAL-2026-3" {
		t.Error(r)
	}
	// The entry for Python is withdrawn, a new one for npm is there, and OSV deleted the third.
	changes = "2026-02-02T00:00:00.9Z,PyPI/MAL-2026-3\n2026-02-02T00:00:00.1Z,npm/MAL-2026-2\n2026-02-01T00:00:00Z,npm/MAL-2026-9\n2026-02-01T00:00:00Z,npm/GHSA-1\n" + changes
	if n := update(); n != 1 || zips != 8 {
		t.Error("second update:", n, zips)
	}
	for _, c := range []struct {
		p    Package
		want string
	}{
		{Package{Name: "my-tool", Version: "1.0", Eco: "pip"}, ""},
		{Package{Name: "left", Version: "2.0.0", Eco: "npm"}, "MAL-2026-2"},
		{Package{Name: "left", Version: "2.0.1", Eco: "npm"}, ""},
		{Package{Name: "left", Version: "2.0.0", Eco: "debian"}, ""},
		{Package{Name: "left", Version: "2.0.0", Eco: "node-pkg", Location: "app/package.json"}, ""}, // The software itself
	} {
		if r := find(c.p); r != c.want {
			t.Errorf("%+v: %q", c.p, r)
		}
	}
}

func TestCheckSystem(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	const good = "5d41402abc4b2a76b9719d911017c592" // hello
	write("usr/bin/ok", "hello", 0o755)
	write("usr/bin/bad", "evil", 0o755)
	write("usr/bin/moved", "other", 0o755)
	write("usr/sbin/login", "evil", 0o755) // The list has the name before the merge of /sbin and /usr/sbin.
	write("usr/lib/x/libpam.so.0", "evil", 0o644)
	write("usr/lib/x/data", "changed", 0o644)
	write("etc/tool.conf", "changed", 0o755)
	list := ""
	for _, n := range []string{"usr/bin/ok", "usr/bin/bad", "usr/bin/moved", "sbin/login", "usr/lib/x/libpam.so.0", "usr/lib/x/data", "etc/tool.conf", "usr/bin/missing"} {
		list += good + "  " + n + "\n"
	}
	write("var/lib/dpkg/info/tool:amd64.md5sums", list, 0o644)
	write("var/lib/dpkg/info/tool:amd64.list", "/.\n/usr/bin/ok\n/usr/bin/bad\n/sbin/login\n/usr/lib/x/libpam.so.0\n", 0o644)
	// A new package replaced the file of this one.
	write("var/lib/dpkg/info/old.md5sums", "00000000000000000000000000000000  usr/bin/ok\n", 0o644)
	write("var/lib/dpkg/info/old.list", "/.\n/usr\n", 0o644)
	write("var/lib/dpkg/diversions", "/bin/moved\n/bin/moved.real\nother\n", 0o644)
	write("var/lib/dpkg/status", "", 0o644)
	if checkSystem(t.Context(), root) != nil {
		t.Error("dpkg worked some seconds ago")
	}
	past := time.Now().Add(-time.Hour)
	for _, p := range []string{"status", "info"} {
		os.Chtimes(filepath.Join(root, "var/lib/dpkg", p), past, past)
	}
	x := checkSystem(t.Context(), root)
	if x == nil || x.Files != 1 || fmt.Sprint(x.Changed) != "[{/usr/bin/bad tool} {/sbin/login tool} {/usr/lib/x/libpam.so.0 tool}]" {
		t.Fatalf("%+v", x)
	}
	if err := x.check(); err != nil {
		t.Error(err)
	}
	if checkSystem(t.Context(), t.TempDir()) != nil {
		t.Error("an empty result is not a good result")
	}
	for _, bad := range []changedFile{{"bin/x", "a"}, {"/bin/\x1b[2J", "a"}, {"", "a"}} {
		if (&integrity{Changed: []changedFile{bad}}).check() == nil {
			t.Errorf("%+v", bad)
		}
	}
}

func TestNewPrograms(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/changes"):
			io.WriteString(w, `[{"Path":"/tmp","Kind":0},{"Path":"/tmp/miner","Kind":1},{"Path":"/usr/bin/ls","Kind":0},{"Path":"/old","Kind":2},{"Path":"/start.sh","Kind":1},{"Path":"/data/x","Kind":1},{"Path":"/log.txt","Kind":1},{"Path":"/link","Kind":1},{"Path":"/gone","Kind":1}]`)
		case strings.HasSuffix(r.URL.Path, "/archive"):
			p := r.URL.Query().Get("path")
			if asked = append(asked, p); r.Method != "HEAD" {
				t.Error("this call sends the file")
			}
			mode := map[string]uint32{"/tmp/miner": 0o755, "/usr/bin/ls": 0o755, "/log.txt": 0o644, "/link": uint32(os.ModeSymlink) | 0o777}[p]
			if mode == 0 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"name":"x","size":2000,"mode":%d}`, mode)))
		default:
			io.WriteString(w, `{"Id":"c1","Name":"/web","Mounts":[{"Type":"bind","Destination":"/start.sh"},{"Type":"volume","Destination":"/data"}]}`)
		}
	}))
	defer srv.Close()
	p, err := (&Docker{base: srv.URL, cl: srv.Client()}).newPrograms(t.Context(), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(p.List) != "[{/tmp/miner 2000 false} {/usr/bin/ls 2000 true}]" || p.More || p.check() != nil {
		t.Errorf("%+v", p)
	}
	if slices.Contains(asked, "/start.sh") || slices.Contains(asked, "/data/x") || slices.Contains(asked, "/tmp") {
		t.Error(asked)
	}
	p.List = append(p.List, containerProgram{Path: "/app/tool"}, containerProgram{Path: "/app/.x"})
	got := ""
	for _, f := range p.findings() {
		got += fmt.Sprint(f.Pkg, " ", f.Sev, " ")
	}
	if got != "/tmp/miner 3 /usr/bin/ls 3 /app/tool 2 /app/.x 3 " {
		t.Error(got)
	}
}
