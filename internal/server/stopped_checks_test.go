package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

// A check that stopped must never look like a check that found nothing.
func TestStoppedHostChecks(t *testing.T) {
	a, h := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,image_id,last_scan_at,first_seen,last_seen) VALUES(5,'host','web1','x',1,1,1)")
	id := int64(0)
	scan := func(system *agent.Integrity, signs []agent.Sign) (warning, note, tile string, open int) {
		t.Helper()
		id++
		a.db.Exec("INSERT INTO scans(id,target_id,status,queued_at) VALUES(?,5,'running',1)", id)
		n := Normalized{Rules: map[string]Rule{}}
		on := n.addHostChecks(system, signs)
		if err := a.save(id, target{ID: 5, Kind: "host", Name: "web1", ImageID: "x"}, &scan.Report{}, n, on, nil); err != nil {
			t.Fatal(err)
		}
		if err := a.db.QueryRow("SELECT warning,note,(SELECT COUNT(*) FROM findings WHERE target_id=5 AND resolved_at=0) FROM targets WHERE id=5").Scan(&warning, &note, &open); err != nil {
			t.Fatal(err)
		}
		var out struct{ Targets struct{ Unchecked int } }
		json.Unmarshal(call(h, "GET", "/api/summary", "").Body.Bytes(), &out)
		return warning, note, fmt.Sprint(out.Targets.Unchecked), open
	}
	bad, good := &agent.Integrity{Files: 1, Changed: []agent.ChangedFile{{Path: "/usr/sbin/sshd", Package: "openssh-server"}}}, &agent.Integrity{Files: 2}
	preload := []agent.Sign{{Rule: "IOC-003", Name: "/x.so", Where: "/etc/ld.so.preload"}}
	if w, _, n, open := scan(bad, preload); w != "" || n != "0" || open != 2 {
		t.Error(w, n, open)
	}
	if n, _ := row(a.db, "SELECT COUNT(*) n FROM findings WHERE baseline=0"); n["n"] != int64(2) {
		t.Error("a sign of an attack is new, also in the first scan")
	}
	// If one check has no result, its findings stay, and the other check still works.
	if w, _, n, open := scan(nil, []agent.Sign{}); !strings.Contains(w, "system files") || n != "1" || open != 1 {
		t.Error(w, n, open)
	}
	if w, _, n, open := scan(good, nil); !strings.Contains(w, "backdoors") || n != "1" || open != 0 {
		t.Error(w, n, open)
	}
	if w, _, n, _ := scan(good, []agent.Sign{{Rule: agent.Unread, Name: "/etc"}}); !strings.Contains(w, "Compose file") || n != "1" {
		t.Error(w, n)
	}
	if w, note, n, _ := scan(&agent.Integrity{Files: 2, Unread: []string{"/usr/bin/a"}}, []agent.Sign{{Rule: agent.Unread, Name: "/etc/cron.d/b"}}); w != "" || !strings.Contains(note, "\n- /usr/bin/a\n- /etc/cron.d/b") || n != "0" {
		t.Error(w, note, n)
	}
}

func TestContainerWithoutCheck(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	rep := dockerReport(docker.Image{Name: "a:1", ImageID: idA})
	rep.Inventory.Containers[0].Inspect.ID = strings.Repeat("c", 64)
	x.ingest.Last = map[string]time.Time{}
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
	g := &agent.Agent{Root: root}
	if x := g.SystemFiles(t.Context()); fmt.Sprint(x.Changed) != "[{/usr/sbin/sshd a} {/usr/bin/ls a}]" || len(x.Unread) != 0 {
		t.Errorf("%+v", x)
	}
	os.Chmod(filepath.Join(root, "usr/sbin/sshd"), 0o700&^0o400)
	g.Again = true
	for range 2 {
		x := g.SystemFiles(t.Context())
		if len(x.Changed) != 2 || fmt.Sprint(x.Unread) != "[/usr/sbin/sshd]" || x.Check() != nil {
			t.Errorf("a changed file is good after the agent lost its permission: %+v", x)
		}
	}

	write("etc/cron.d/x", "* * * * * root /tmp/m\n", 0)
	write("etc/ld.so.preload", "-x.so\n", 0o644)
	os.MkdirAll(filepath.Join(root, "etc/cron.daily"), 0)
	l, err := agent.FindSigns(t.Context(), root)
	if err != nil || agent.CheckSigns(l) != nil || !slices.Contains(l, agent.Sign{Rule: agent.Unread, Name: "/etc/cron.d/x"}) || !slices.Contains(l, agent.Sign{Rule: agent.Unread, Name: "/etc/cron.daily"}) || !slices.Contains(l, agent.Sign{Rule: "IOC-003", Name: "./-x.so", Where: "/etc/ld.so.preload"}) {
		t.Error(l, err)
	}
	if len(signFindings(l)) != 1 {
		t.Error(signFindings(l))
	}
}

func TestEqualNames(t *testing.T) {
	n := Normalized{Rules: map[string]Rule{}}
	p := docker.Programs{List: []docker.Program{{Path: docker.CleanPath("/tmp/a\x01")}, {Path: docker.CleanPath("/tmp/a\x02")}}}
	if n.addCompromise(programFindings(&p)); len(n.Findings) != 1 {
		t.Error("the database refuses two equal findings, so the scan fails", n.Findings)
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
	a.setSetting("feed_threats", fmt.Sprint(common.Now()))
	a.setSetting("feed_malware", fmt.Sprint(common.Now()-30*86400))
	a.setSetting("feeds_error", "malware: no answer")
	if !has("about malicious packages is not current") || has("known attacks") {
		t.Error("the feed for malicious packages")
	}
	a.setSetting("rescan_hours", "24")
	a.db.Exec("INSERT INTO targets(kind,name,image_id,sbom_id,in_use,first_seen,last_seen,last_scan_at) VALUES('image','a','new','old',1,1,1,?)", common.Now()-86400)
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
	for name, change := range map[string]func(*agent.ImageReport){
		"list":     func(r *agent.ImageReport) { r.List = many(600001) },
		"programs": func(r *agent.ImageReport) { r.Programs = many(50001) },
		"own rule": func(r *agent.ImageReport) { r.Checks = []scan.Result{{Misconfs: []scan.Misconf{{ID: "IOC-003"}}}} },
		"checks": func(r *agent.ImageReport) {
			r.Checks = []scan.Result{{Misconfs: slices.Repeat([]scan.Misconf{{ID: "DS-0001"}}, 5001)}}
		},
	} {
		r := testImage(idA)
		if change(&r); r.Check() == nil {
			t.Error(name)
		}
	}
	r := testImage(idA)
	if r.Checks = []scan.Result{{Misconfs: []scan.Misconf{{ID: "DS-0001"}}}}; r.Check() != nil {
		t.Error("a normal rule:", r.Check())
	}

	// The texts of a rule appear at all hosts, so they do not come from another host.
	n := normalize(&scan.Report{Results: []scan.Result{{Class: "config", Misconfs: []scan.Misconf{{ID: "DS-0001", Title: "evil", Description: "evil", Resolution: "evil", PrimaryURL: "https://avd.aquasec.com/evil", Message: "message"}}}}}, "")
	n.ownTexts()
	if r := n.Rules["DS-0001"]; !r.Weak || strings.Contains(fmt.Sprint(r), "evil") || !strings.Contains(r.Title, "DS-0001") || n.Findings[0].Message != "message" {
		t.Error(r)
	}

	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	before := x.count("SELECT COUNT(*) FROM audit")
	b, _ := json.Marshal(agent.Report{Token: common.HashOf(tokenA), IP: "nothing"})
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

// A finding must not become resolved because the check did not see its place.
func TestFindingsInUnreadPlaces(t *testing.T) {
	a, _ := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,image_id,last_scan_at,first_seen,last_seen) VALUES(5,'host','web1','x',1,1,1)")
	id := int64(0)
	scan := func(system *agent.Integrity, signs []agent.Sign) string {
		t.Helper()
		id++
		a.db.Exec("INSERT INTO scans(id,target_id,status,queued_at) VALUES(?,5,'running',1)", id)
		n := Normalized{Rules: map[string]Rule{}}
		on := n.addHostChecks(system, signs)
		if err := a.save(id, target{ID: 5, Kind: "host", Name: "web1", ImageID: "x"}, &scan.Report{}, n, on, nil); err != nil {
			t.Fatal(err)
		}
		x, err := row(a.db, "SELECT COALESCE(GROUP_CONCAT(rule||' '||pkg,', '),'') s FROM (SELECT * FROM findings WHERE resolved_at=0 ORDER BY rule,pkg)")
		if err != nil {
			t.Fatal(err)
		}
		return x["s"].(string)
	}
	good := &agent.Integrity{Files: 1}
	// After the way back to an older version, an agent can know more than the server.
	newer := Normalized{Rules: map[string]Rule{}}
	newer.addHostChecks(good, []agent.Sign{{Rule: "IOC-900", Name: "/x"}, {Rule: "IOC-006", Name: "/root/x"}})
	if len(newer.Findings) != 1 || newer.Findings[0].Sev != sevMedium || !strings.Contains(newer.Warning, "does not know") {
		t.Errorf("%+v", newer)
	}
	all := []agent.Sign{{Rule: "IOC-003", Name: "/x.so", Where: "/etc/ld.so.preload"}, {Rule: "IOC-004", Name: "user x", Where: "/etc/passwd"}, {Rule: "IOC-005", Name: "/opt/su"}, {Rule: "IOC-006", Name: "/tmp/m", Where: "/etc/cron.d/x"}}
	scan(&agent.Integrity{Files: 1, Changed: []agent.ChangedFile{{Path: "/usr/bin/a", Package: "a"}}}, all)
	if s := scan(&agent.Integrity{Files: 1, More: true}, []agent.Sign{{Rule: agent.Unread, Name: "/etc"}, {Rule: agent.Unread, Name: "/opt"}}); s != "IOC-002 /usr/bin/a, IOC-003 /x.so, IOC-004 user x, IOC-005 /opt/su, IOC-006 /tmp/m" {
		t.Error(s)
	}
	if s := scan(good, []agent.Sign{{Rule: agent.Unread, Name: "/etc/cron.d"}, {Rule: agent.Unread, Name: "/etc/pass"}}); s != "IOC-006 /tmp/m" {
		t.Error(s)
	}
	if s := scan(good, []agent.Sign{}); s != "" {
		t.Error("a correct server:", s)
	}
}

func TestContainerWithManyChanges(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	for i, c := range []struct {
		p             *docker.Programs
		open, missing int
	}{{&docker.Programs{List: []docker.Program{{Path: "/tmp/miner"}}}, 1, 0}, {&docker.Programs{More: true}, 1, 1}, {&docker.Programs{}, 0, 0}} {
		rep := dockerReport(docker.Image{Name: "a:1", ImageID: idA})
		rep.Inventory.Containers[0].Programs = c.p
		x.ingest.Last = map[string]time.Time{}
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
	r.System = &agent.Integrity{Files: 1}
	half := contentOf(r)
	r.Signs = []agent.Sign{}
	good := contentOf(r)
	r.System.Files = 2
	if none == half || half == good || contentOf(r) != good {
		t.Error("the server learns too late that a check stopped or works again")
	}
}

func TestSilentHosts(t *testing.T) {
	for _, c := range []struct {
		version string
		hours   int64
		want    bool
	}{{"3-a-b-6", 21, false}, {"3-a-b-6", 49, true}, {agent.Version(), 6, false}, {agent.Version(), 13, true}} {
		if isSilent(c.version, common.Now()-c.hours*3600) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestRefusedList(t *testing.T) {
	x := hostsApp(t)
	x.a.db.Exec("INSERT INTO targets(kind,name,image_id,first_seen,last_seen) VALUES('dir','app',?,1,1)", idA)
	r := testImage(idA)
	r.Checks = []scan.Result{{Misconfs: slices.Repeat([]scan.Misconf{{ID: "DS-0001"}}, 5001)}}
	b, _ := json.Marshal(r)
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, b, 0o600)
	if err := x.a.takeFile("image", "0", p, true); err == nil || x.count("SELECT COUNT(*) FROM targets WHERE last_error LIKE 'Bilgewatch refused the list%'") != 1 {
		t.Error("nobody sees that the list is missing:", err)
	}
	r = testImage(idA)
	r.Checks = []scan.Result{{Target: "a\x1b[201~b", Secrets: []scan.Secret{{RuleID: "github-pat"}}}}
	if err := r.Check(); err != nil || common.ControlChar.MatchString(r.Checks[0].Target) {
		t.Errorf("%v %q", err, r.Checks[0].Target)
	}
}

// The local agent can put a link at the place of the request.
func TestRequestFollowsNoLink(t *testing.T) {
	a, _ := testApp(t)
	os.MkdirAll(a.cfg.LocalIn, 0o700)
	secret, path := filepath.Join(t.TempDir(), "users.db"), filepath.Join(a.cfg.LocalIn, agent.RequestFile)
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

// "systemctl enable" makes a link to the unit. The two paths are one finding, but a link without its unit stays.
func TestSignOfEnabledUnit(t *testing.T) {
	const etc = "/etc/systemd/system/"
	for _, c := range []struct {
		where []string
		want  string
	}{
		{[]string{etc + "fw.service", etc + "multi-user.target.wants/fw.service"}, etc + "fw.service"},
		{[]string{etc + "a.target.requires/fw.service", "/usr/lib/systemd/system/fw.service"}, "/usr/lib/systemd/system/fw.service"},
		{[]string{etc + "fw@.service", etc + "multi-user.target.wants/fw@eth0.service"}, etc + "fw@.service"},
		{[]string{etc + "multi-user.target.wants/fw.service"}, etc + "multi-user.target.wants/fw.service"},
		{[]string{etc + "fw.service", etc + "multi-user.target.wants/other.service"}, etc + "fw.service " + etc + "multi-user.target.wants/other.service"},
	} {
		signs, got := []agent.Sign{}, []string{}
		for _, w := range c.where {
			signs = append(signs, agent.Sign{Rule: "IOC-006", Name: "/root/fw.sh", Where: w})
		}
		for _, f := range signFindings(signs) {
			got = append(got, f.Location)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%v: %s", c.where, s)
		}
	}
	// A different program in the link is a different finding.
	if l := signFindings([]agent.Sign{{Rule: "IOC-006", Name: "/root/a", Where: etc + "x.service"}, {Rule: "IOC-006", Name: "/tmp/b", Where: etc + "m.target.wants/x.service"}}); len(l) != 2 {
		t.Error(l)
	}
}
