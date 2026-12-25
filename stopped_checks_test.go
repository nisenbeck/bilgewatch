package main

import (
	"encoding/json"
	"errors"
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

// A check that stopped must never look like a check that found nothing.
func TestStoppedHostChecks(t *testing.T) {
	a, h := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,image_id,last_scan_at,first_seen,last_seen) VALUES(5,'host','web1','x',1,1,1)")
	id := int64(0)
	scan := func(system *integrity, signs []sign) (warning, note, tile string, open int) {
		t.Helper()
		id++
		a.db.Exec("INSERT INTO scans(id,target_id,status,queued_at) VALUES(?,5,'running',1)", id)
		n := Normalized{Rules: map[string]Rule{}}
		on := n.addHostChecks(system, signs)
		if err := a.save(id, target{ID: 5, Kind: "host", Name: "web1", ImageID: "x"}, &Report{}, n, on, nil); err != nil {
			t.Fatal(err)
		}
		if err := a.db.QueryRow("SELECT warning,note,(SELECT COUNT(*) FROM findings WHERE target_id=5 AND resolved_at=0) FROM targets WHERE id=5").Scan(&warning, &note, &open); err != nil {
			t.Fatal(err)
		}
		var out struct{ Targets struct{ Unchecked int } }
		json.Unmarshal(call(h, "GET", "/api/summary", "").Body.Bytes(), &out)
		return warning, note, fmt.Sprint(out.Targets.Unchecked), open
	}
	bad, good := &integrity{Files: 1, Changed: []changedFile{{"/usr/sbin/sshd", "openssh-server"}}}, &integrity{Files: 2}
	preload := []sign{{"IOC-003", "/x.so", "/etc/ld.so.preload"}}
	if w, _, n, open := scan(bad, preload); w != "" || n != "0" || open != 2 {
		t.Error(w, n, open)
	}
	if n, _ := row(a.db, "SELECT COUNT(*) n FROM findings WHERE baseline=0"); n["n"] != int64(2) {
		t.Error("a sign of an attack is new, also in the first scan")
	}
	// If one check has no result, its findings stay, and the other check still works.
	if w, _, n, open := scan(nil, []sign{}); !strings.Contains(w, "system files") || n != "1" || open != 1 {
		t.Error(w, n, open)
	}
	if w, _, n, open := scan(good, nil); !strings.Contains(w, "backdoors") || n != "1" || open != 0 {
		t.Error(w, n, open)
	}
	if w, _, n, _ := scan(good, []sign{{unread, "/etc", ""}}); !strings.Contains(w, "Compose file") || n != "1" {
		t.Error(w, n)
	}
	if w, note, n, _ := scan(&integrity{Files: 2, Unread: []string{"/usr/bin/a"}}, []sign{{unread, "/etc/cron.d/b", ""}}); w != "" || !strings.Contains(note, "\n- /usr/bin/a\n- /etc/cron.d/b") || n != "0" {
		t.Error(w, note, n)
	}
}

func TestContainerWithoutCheck(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	rep := dockerReport(imageTarget{Name: "a:1", ImageID: idA})
	rep.Inventory.Containers[0].Inspect.ID = strings.Repeat("c", 64)
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 200, "Authorization", "Bearer "+tokenA, "X-Real-IP", "192.0.2.7")
	var tg target
	if err := x.a.db.QueryRow("SELECT id,kind,name,image_id,host_id FROM targets WHERE kind='container'").Scan(&tg.ID, &tg.Kind, &tg.Name, &tg.ImageID, &tg.Host); err != nil {
		t.Fatal(err)
	}
	if err := x.a.scanTarget(t.Context(), 1000, tg); err != nil {
		t.Fatal(err)
	}
	if n := x.count("SELECT COUNT(*) FROM targets t WHERE warning LIKE '%could not look for new programs%' AND sources='container' AND " + unchecked); n != 1 {
		t.Error("a running container without a result looks good")
	}
}

func TestOldResults(t *testing.T) {
	g := &agent{app: &App{cfg: Config{DockerHost: "tcp://127.0.0.1:1"}}, root: t.TempDir()}
	old := time.Now().Add(-90 * 24 * time.Hour).Unix()
	g.state.System, g.state.SystemAt, g.state.Signs, g.state.SignsAt = &integrity{Files: 1}, old, []sign{}, old
	if g.systemFiles(t.Context()) != nil || g.hostSigns(t.Context()) != nil {
		t.Error("the agent sends a result from 90 days ago as a new one")
	}
	if g.state.SignsTry == 0 {
		t.Error("the agent repeats the check each minute")
	}
	inv := &inventory{Containers: []containerTarget{{Name: "web", Running: true}}}
	inv.Containers[0].Inspect.ID = "c1"
	g.state.Containers = map[string]checkedContainer{"c1": {Good: old, Programs: &containerPrograms{}}}
	g.lookIntoContainers(t.Context(), NewDocker("tcp://127.0.0.1:1"), inv)
	if inv.Containers[0].Programs != nil {
		t.Error("an old result of a container")
	}
	if dpkgBusy(time.Now().Add(time.Hour)) || !dpkgBusy(time.Now()) {
		t.Error("a time in the future stops the check")
	}
}

func TestUnreadableFiles(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read each file")
	}
	root := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	const sum = "5d41402abc4b2a76b9719d911017c592  " // hello
	write("usr/bin/ok", "hello", 0o755)
	write("usr/sbin/sshd", "evil", 0o755)
	os.Symlink("ok", filepath.Join(root, "usr/bin/ls"))
	os.Symlink("ok", filepath.Join(root, "usr/lib/doc")) // Not a program
	write("var/lib/dpkg/info/a.md5sums", sum+"usr/bin/ok\n"+sum+"usr/sbin/sshd\n"+sum+"usr/bin/ls\n"+sum+"usr/lib/doc\n", 0o644)
	write("var/lib/dpkg/info/a.list", "/usr/bin/ok\n/usr/sbin/sshd\n/usr/bin/ls\n/usr/lib/doc\n", 0o644)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(root, "var/lib/dpkg/info"), past, past)
	g := &agent{app: &App{}, root: root}
	if x := g.systemFiles(t.Context()); fmt.Sprint(x.Changed) != "[{/usr/sbin/sshd a} {/usr/bin/ls a}]" || len(x.Unread) != 0 {
		t.Errorf("%+v", x)
	}
	os.Chmod(filepath.Join(root, "usr/sbin/sshd"), 0o700&^0o400)
	g.again = true
	for range 2 {
		x := g.systemFiles(t.Context())
		if len(x.Changed) != 2 || fmt.Sprint(x.Unread) != "[/usr/sbin/sshd]" || x.check() != nil {
			t.Errorf("a changed file is good after the agent lost its permission: %+v", x)
		}
	}

	write("etc/cron.d/x", "* * * * * root /tmp/m\n", 0)
	write("etc/ld.so.preload", "-x.so\n", 0o644)
	os.MkdirAll(filepath.Join(root, "etc/cron.daily"), 0)
	l, err := findSigns(t.Context(), root)
	if err != nil || checkSigns(l) != nil || !slices.Contains(l, sign{unread, "/etc/cron.d/x", ""}) || !slices.Contains(l, sign{unread, "/etc/cron.daily", ""}) || !slices.Contains(l, sign{"IOC-003", "./-x.so", "/etc/ld.so.preload"}) {
		t.Error(l, err)
	}
	if len(signFindings(l)) != 1 {
		t.Error(signFindings(l))
	}
}

func TestEqualNames(t *testing.T) {
	n := Normalized{Rules: map[string]Rule{}}
	p := containerPrograms{List: []containerProgram{{Path: cleanPath("/tmp/a\x01")}, {Path: cleanPath("/tmp/a\x02")}}}
	if n.addCompromise(p.findings()); len(n.Findings) != 1 {
		t.Error("the database refuses two equal findings, so the scan fails", n.Findings)
	}
}

func TestFileChanges(t *testing.T) {
	var l fileChanges
	if err := l.read(strings.NewReader("null")); err != nil || len(l) != 0 {
		t.Error(l, err)
	}
	if err := l.read(strings.NewReader(`[{"Path":"/a","Kind":1},{"Path":"/b`)); err == nil || errors.Is(err, errManyChanges) {
		t.Error(l, err)
	}
	l = nil
	many := io.MultiReader(strings.NewReader("["), strings.NewReader(strings.Repeat(`{"Path":"/a","Kind":1},`, maxChanges+1)), strings.NewReader(`{}]`))
	if err := l.read(many); !errors.Is(err, errManyChanges) || len(l) != maxChanges {
		t.Error(len(l), err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/changes") {
			io.WriteString(w, "[{\"Path\":\"/tmp/\xff\",\"Kind\":1}]")
			return
		}
		io.WriteString(w, `{"Id":"c1"}`)
	}))
	defer srv.Close()
	if x, err := NewDocker("tcp://"+srv.Listener.Addr().String()).newPrograms(t.Context(), "c1"); err != nil || !x.More {
		t.Error("a program with a strange name is invisible", x, err)
	}
}

func TestMalwareTwice(t *testing.T) {
	var e osvEntry
	json.Unmarshal([]byte(`{"id":"MAL-2026-1","affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0"]},{"package":{"ecosystem":"npm","name":"a"},"versions":["2.0"]}]}`), &e)
	if l := e.list(); len(l) != 1 || !l[0].bad.has("1.0") || !l[0].bad.has("2.0") {
		t.Errorf("%+v", l)
	}
}

// Data that is too old must be a problem on the dashboard.
func TestOldDataProblems(t *testing.T) {
	a, _ := testApp(t)
	a.cfg.Feeds = true
	has := func(text string) bool {
		t.Helper()
		l, err := a.problems(0)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(l, func(p problem) bool { return strings.Contains(p.Text, text) })
	}
	a.setSetting("feed_threats", fmt.Sprint(now()))
	a.setSetting("feed_malware", fmt.Sprint(now()-30*86400))
	a.setSetting("feeds_error", "malware: no answer")
	if !has("about malicious packages is not current") || has("known attacks") {
		t.Error("the feed for malicious packages")
	}
	a.setSetting("rescan_hours", "24")
	a.db.Exec("INSERT INTO targets(kind,name,image_id,sbom_id,in_use,first_seen,last_seen,last_scan_at) VALUES('image','a','new','old',1,1,1,?)", now()-86400)
	if has("did not send the contents") {
		t.Error("one day is normal")
	}
	a.db.Exec("UPDATE targets SET last_scan_at=1")
	if !has("did not send the contents of 1 image") {
		t.Error("the findings of an old image stay without a message")
	}
}

func TestHostileHost(t *testing.T) {
	many := func(n int) json.RawMessage { return json.RawMessage(`[` + strings.Repeat("{},", n) + `{}]`) }
	for name, change := range map[string]func(*imageReport){
		"list":     func(r *imageReport) { r.List = many(600001) },
		"programs": func(r *imageReport) { r.Programs = many(50001) },
		"own rule": func(r *imageReport) { r.Checks = []rResult{{Misconfs: []rMisconf{{ID: "IOC-003"}}}} },
		"checks": func(r *imageReport) {
			r.Checks = []rResult{{Misconfs: slices.Repeat([]rMisconf{{ID: "DS-0001"}}, 5001)}}
		},
	} {
		r := testImage(idA)
		if change(&r); r.check() == nil {
			t.Error(name)
		}
	}
	r := testImage(idA)
	if r.Checks = []rResult{{Misconfs: []rMisconf{{ID: "DS-0001"}}}}; r.check() != nil {
		t.Error("a normal rule:", r.check())
	}

	// The texts of a rule appear at all hosts, so they do not come from another host.
	n := normalize(&Report{Results: []rResult{{Class: "config", Misconfs: []rMisconf{{ID: "DS-0001", Title: "evil", Description: "evil", Resolution: "evil", PrimaryURL: "https://avd.aquasec.com/evil", Message: "message"}}}}}, "")
	n.ownTexts()
	if r := n.Rules["DS-0001"]; !r.Weak || strings.Contains(fmt.Sprint(r), "evil") || !strings.Contains(r.Title, "DS-0001") || n.Findings[0].Message != "message" {
		t.Error(r)
	}

	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	before := x.count("SELECT COUNT(*) FROM audit")
	b, _ := json.Marshal(agentReport{Token: hashOf(tokenA), IP: "nothing"})
	p := filepath.Join(t.TempDir(), "refused-1.json")
	os.WriteFile(p, b, 0o600)
	if err := x.a.takeFile("refused", "1", p, false); err == nil || x.count("SELECT COUNT(*) FROM audit") != before {
		t.Error("a file without an address:", err)
	}

	x.a.db.Exec("INSERT INTO rules(id,class,title) VALUES('DS-0001','misconfig','x'),('DS-0002','misconfig','x')")
	x.a.db.Exec("INSERT INTO ignores(rule,reason,created_at) VALUES('DS-0002','x',1)")
	if err := x.a.housekeeping(); err != nil || x.count("SELECT COUNT(*) FROM rules WHERE id LIKE 'DS-%'") != 1 {
		t.Error("unused rules stay forever", err)
	}
}

func TestShowWritesNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := (&agent{app: &App{}}).save(); err != nil {
		t.Error(err)
	}
	if l, _ := os.ReadDir("."); len(l) != 0 {
		t.Error("root writes into the folder of the user:", l)
	}
}

// The results are from the real apt.
func TestPins(t *testing.T) {
	debian := aptSource{prio: 500, site: "deb.debian.org", component: "main", head: map[string]string{"Origin": "Debian", "Label": "Debian", "Suite": "stable", "Codename": "trixie"}}
	security := aptSource{prio: 500, site: "deb.debian.org", component: "main", head: map[string]string{"Origin": "Debian", "Label": "Debian-Security", "Suite": "stable-security"}}
	for _, c := range []struct{ rules, name, want string }{
		{"", "a", "3"},
		{"Package: *\nPin: release l=Debian-Security\nPin-Priority: -1\n", "a", "2"},
		{"Package: *\nPin: release n=trixie\nPin-Priority: 50\n\nPackage: *\nPin: release l=Debian-Security\nPin-Priority: -1\n", "a", "1"},
		{"Package: a*\nPin: version 1*\nPin-Priority: 1001\n", "a", "1"},
		{"Package: a*\nPin: version 1*\nPin-Priority: 1001\n", "b", "3"},
		// A special rule is for a version, and not for a source: here also for the version that only a forbidden source has.
		{"Package: *\nPin: release l=Debian-Security\nPin-Priority: -1\n\nPackage: /^lib.*/\nPin: origin \"deb.debian.org\"\nPin-Priority: 600\n", "libx", "3"},
		// A priority below 0 blocks a version. The case is not important.
		{"Package: a\nPin: release a=*\nPin-Priority: -10\n", "a", "1"}, {"Package: a\nPin: release *\nPin-Priority: -1\n", "a", "1"},
		{"Package: a\nPin: release o=*\nPin-Priority: -1\n", "a", "1"}, {"Package: a\nPin: release o=debian\nPin-Priority: -1\n", "a", "1"},
		{"Package: src:a\nPin: release o=Debian\nPin-Priority: -1\n", "a", "1"}, {"Package: src:b\nPin: release o=Debian\nPin-Priority: -1\n", "a", "3"},
		{"Package: *\nPin: release o=Debian\nPin-Priority: never\n", "a", "1"},
		{"Package: a\nPin: release o=Debian\nPin-Priority: never\n", "a", "3"}, {"Package: A\nPin: release o=Debian\nPin-Priority: -1\n", "a", "3"},
		{"Package: *\nPin: release a=now\nPin-Priority: 990\n", "a", "1"}, {"Package: *\nPin: release *\nPin-Priority: 50\n", "a", "3"},
	} {
		f := filepath.Join(t.TempDir(), "x.pref")
		os.WriteFile(f, []byte(c.rules), 0o600)
		pins := readPins([]string{f})
		p := &installedPkg{version: "1", offers: map[string]*offer{}}
		add := func(s aptSource, version string, prio int) {
			rule, n := packagePrio(pins, s, c.name, c.name, version, prio)
			p.add(version, rule, n)
		}
		add(installedSource, "1", sourcePrio(pins, installedSource))
		add(debian, "2", sourcePrio(pins, debian))
		add(security, "3", sourcePrio(pins, security))
		if got := p.best(); got != c.want {
			t.Errorf("%q for %s: %s, want %s", c.rules, c.name, got, c.want)
		}
	}
}

// A finding must not become resolved because the check did not see its place.
func TestFindingsInUnreadPlaces(t *testing.T) {
	a, _ := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,image_id,last_scan_at,first_seen,last_seen) VALUES(5,'host','web1','x',1,1,1)")
	id := int64(0)
	scan := func(system *integrity, signs []sign) string {
		t.Helper()
		id++
		a.db.Exec("INSERT INTO scans(id,target_id,status,queued_at) VALUES(?,5,'running',1)", id)
		n := Normalized{Rules: map[string]Rule{}}
		on := n.addHostChecks(system, signs)
		if err := a.save(id, target{ID: 5, Kind: "host", Name: "web1", ImageID: "x"}, &Report{}, n, on, nil); err != nil {
			t.Fatal(err)
		}
		x, err := row(a.db, "SELECT COALESCE(GROUP_CONCAT(rule||' '||pkg,', '),'') s FROM (SELECT * FROM findings WHERE resolved_at=0 ORDER BY rule,pkg)")
		if err != nil {
			t.Fatal(err)
		}
		return x["s"].(string)
	}
	good := &integrity{Files: 1}
	all := []sign{{"IOC-003", "/x.so", "/etc/ld.so.preload"}, {"IOC-004", "user x", "/etc/passwd"}, {"IOC-005", "/opt/su", ""}, {"IOC-006", "/tmp/m", "/etc/cron.d/x"}}
	scan(&integrity{Files: 1, Changed: []changedFile{{"/usr/bin/a", "a"}}}, all)
	if s := scan(&integrity{Files: 1, More: true}, []sign{{unread, "/etc", ""}, {unread, "/opt", ""}}); s != "IOC-002 /usr/bin/a, IOC-003 /x.so, IOC-004 user x, IOC-005 /opt/su, IOC-006 /tmp/m" {
		t.Error(s)
	}
	if s := scan(good, []sign{{unread, "/etc/cron.d", ""}, {unread, "/etc/pass", ""}}); s != "IOC-006 /tmp/m" {
		t.Error(s)
	}
	if s := scan(good, []sign{}); s != "" {
		t.Error("a correct server:", s)
	}
}

func TestContainerWithManyChanges(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	for i, c := range []struct {
		p             *containerPrograms
		open, missing int
	}{{&containerPrograms{List: []containerProgram{{Path: "/tmp/miner"}}}, 1, 0}, {&containerPrograms{More: true}, 1, 1}, {&containerPrograms{}, 0, 0}} {
		rep := dockerReport(imageTarget{Name: "a:1", ImageID: idA})
		rep.Inventory.Containers[0].Programs = c.p
		x.ingest.last = map[string]time.Time{}
		x.send("/v1/report", packed(rep), 200, "Authorization", "Bearer "+tokenA, "X-Real-IP", "192.0.2.7")
		var tg target
		x.a.db.QueryRow("SELECT id,kind,name,image_id,host_id FROM targets WHERE kind='container'").Scan(&tg.ID, &tg.Kind, &tg.Name, &tg.ImageID, &tg.Host)
		if err := x.a.scanTarget(t.Context(), int64(1000+i), tg); err != nil {
			t.Fatal(err)
		}
		if n := x.count("SELECT COUNT(*) FROM findings WHERE rule='IOC-001' AND resolved_at=0"); n != c.open {
			t.Errorf("%d: %d open findings", i, n)
		}
		if n := x.count("SELECT COUNT(*) FROM targets t WHERE kind='container' AND " + unchecked); n != c.missing {
			t.Errorf("%d: not examined: %d", i, n)
		}
	}
}

func TestCheckStateStartsScan(t *testing.T) {
	r := testReport(dpkg)
	none := contentOf(r)
	r.System = &integrity{Files: 1}
	half := contentOf(r)
	r.Signs = []sign{}
	good := contentOf(r)
	r.System.Files = 2
	if none == half || half == good || contentOf(r) != good {
		t.Error("the server learns too late that a check stopped or works again")
	}
}

func TestWrongClock(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).Unix()
	if !older(future, time.Hour) || !older(0, time.Hour) || older(now(), time.Hour) {
		t.Error("a time in the future stops a check")
	}
}

func TestSilentHosts(t *testing.T) {
	for _, c := range []struct {
		version string
		hours   int64
		want    bool
	}{{"3-a-b-6", 21, false}, {"3-a-b-6", 49, true}, {agentVersion(), 6, false}, {agentVersion(), 13, true}} {
		if isSilent(c.version, now()-c.hours*3600) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestRefusedList(t *testing.T) {
	x := hostsApp(t)
	x.a.db.Exec("INSERT INTO targets(kind,name,image_id,first_seen,last_seen) VALUES('dir','app',?,1,1)", idA)
	r := testImage(idA)
	r.Checks = []rResult{{Misconfs: slices.Repeat([]rMisconf{{ID: "DS-0001"}}, 5001)}}
	b, _ := json.Marshal(r)
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, b, 0o600)
	if err := x.a.takeFile("image", "0", p, true); err == nil || x.count("SELECT COUNT(*) FROM targets WHERE last_error LIKE 'Bilgewatch refused the list%'") != 1 {
		t.Error("nobody sees that the list is missing:", err)
	}
	r = testImage(idA)
	r.Checks = []rResult{{Target: "a\x1b[201~b", Secrets: []rSecret{{RuleID: "github-pat"}}}}
	if err := r.check(); err != nil || controlChar.MatchString(r.Checks[0].Target) {
		t.Errorf("%v %q", err, r.Checks[0].Target)
	}
}

// The local agent can put a link at the place of the request.
func TestRequestFollowsNoLink(t *testing.T) {
	a, _ := testApp(t)
	os.MkdirAll(a.cfg.LocalIn, 0o700)
	secret, path := filepath.Join(t.TempDir(), "users.db"), filepath.Join(a.cfg.LocalIn, requestFile)
	os.WriteFile(secret, []byte("data"), 0o600)
	if err := os.Symlink(secret, path); err != nil {
		t.Fatal(err)
	}
	if err := a.askLocal(true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "data" {
		t.Errorf("the request replaced a different file: %q", b)
	}
	if b, _ := os.ReadFile(path); string(b) != "all" {
		t.Errorf("request: %q", b)
	}
	if es, _ := os.ReadDir(a.cfg.LocalIn); len(es) != 1 {
		t.Error(es)
	}
}
