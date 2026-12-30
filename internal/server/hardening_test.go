package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/scan"
)

func TestHardening(t *testing.T) {
	a, _ := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO targets(id,kind,name,image_id,last_scan_at,first_seen,last_seen,sources) VALUES(5,'host','web1','x',1,1,1,'vuln')")
	id := int64(0)
	save := func(h *agent.Hardening) (open, note string) {
		t.Helper()
		id++
		exec("INSERT INTO scans(id,target_id,trigger,status,queued_at) VALUES(?,5,'x','running',1)", id)
		n := Normalized{Rules: map[string]Rule{}}
		on := n.addHardening(h)
		if err := a.save(id, target{ID: 5, Kind: "host", Name: "web1", ImageID: "x"}, &scan.Report{}, n, on, nil); err != nil {
			t.Fatal(err)
		}
		if err := a.db.QueryRow("SELECT COALESCE((SELECT GROUP_CONCAT(x,' ') FROM (SELECT rule||':'||pkg||':'||sev x FROM findings WHERE target_id=5 AND resolved_at=0 ORDER BY rule)),''),note FROM targets WHERE id=5").Scan(&open, &note); err != nil {
			t.Fatal(err)
		}
		return open, note
	}
	password := agent.Setting{Rule: "HST-001", Name: "PasswordAuthentication", Value: "yes"}
	kernel := agent.Setting{Rule: "HST-004", Name: "kernel.kptr_restrict", Value: "0"}
	const both = "HST-001:PasswordAuthentication:2 HST-004:kernel.kptr_restrict:1"
	if open, note := save(&agent.Hardening{SSH: []agent.Setting{password}, Kernel: []agent.Setting{kernel}}); open != both || note != "" {
		t.Error(open, note)
	}
	if n, _ := row(a.db, "SELECT COUNT(*) n FROM findings WHERE baseline=0"); n["n"] != int64(0) {
		t.Error("the first result after an update must not look like new problems")
	}
	// A check without a result keeps its findings, and the page shows the reason.
	if open, note := save(nil); open != both || !strings.Contains(note, "Update the agent") {
		t.Error(open, note)
	}
	if open, note := save(&agent.Hardening{Kernel: []agent.Setting{}, Unread: []string{"/etc/ssh/x.conf"}}); open != "HST-001:PasswordAuthentication:2" || !strings.Contains(note, "did not examine the settings of SSH") || !strings.Contains(note, "\n- /etc/ssh/x.conf") {
		t.Error(open, note)
	}
	if s, _ := row(a.db, "SELECT sources FROM targets WHERE id=5"); s["sources"] != "vuln,kernel" {
		t.Error(s)
	}
	if open, note := save(&agent.Hardening{SSH: []agent.Setting{}}); open != "" || !strings.Contains(note, "could not examine the settings of the kernel") {
		t.Error(open, note)
	}
	password.Match = true
	if open, _ := save(&agent.Hardening{SSH: []agent.Setting{password}, Kernel: []agent.Setting{}}); open != "HST-001:PasswordAuthentication:1" {
		t.Error(open)
	}
	// The setting was in a file that the agent must not read anymore.
	password.File = "/etc/ssh/sshd_config.d/x.conf"
	save(&agent.Hardening{SSH: []agent.Setting{password}, Kernel: []agent.Setting{}})
	if open, _ := save(&agent.Hardening{SSH: []agent.Setting{}, Kernel: []agent.Setting{}, Unread: []string{password.File}}); open != "HST-001:PasswordAuthentication:1" {
		t.Error("a finding is closed, but nobody examined it:", open)
	}
	if open, _ := save(&agent.Hardening{SSH: []agent.Setting{}, Kernel: []agent.Setting{}, Unread: []string{"/etc/ssh/sshd_config.d"}}); open != "HST-001:PasswordAuthentication:1" {
		t.Error("a finding is closed, but nobody examined it:", open)
	}
	if open, _ := save(&agent.Hardening{SSH: []agent.Setting{}, Kernel: []agent.Setting{}, Unread: []string{"/etc/ssh/other.conf"}}); open != "" {
		t.Error(open)
	}
	// The agent can be newer than the server, and a list can have a rule of the other check.
	if open, note := save(&agent.Hardening{SSH: []agent.Setting{kernel, {Rule: "HST-900", Name: "x", Value: "1"}}, Kernel: []agent.Setting{}}); open != "" || !strings.Contains(note, "newest version") {
		t.Error(open, note)
	}
	for _, h := range []*agent.Hardening{nil, {}, {SSH: []agent.Setting{}}, {SSH: []agent.Setting{}, Kernel: []agent.Setting{}}, {SSH: []agent.Setting{password}, Kernel: []agent.Setting{}}} {
		for _, o := range []*agent.Hardening{nil, {}, {SSH: []agent.Setting{}}, {SSH: []agent.Setting{}, Kernel: []agent.Setting{}}, {SSH: []agent.Setting{password}, Kernel: []agent.Setting{}}} {
			if same := contentOf(agent.Report{Hardening: h}) == contentOf(agent.Report{Hardening: o}); same != (h == o || settingKey(h) == settingKey(o)) {
				t.Error("a change must start a scan:", settingKey(h), settingKey(o))
			}
		}
	}
}

// Only the usual ports of databases count, and only if other computers can connect.
func TestOpenDatabases(t *testing.T) {
	a, _ := testApp(t)
	service := func(port int, open bool, unit string) agent.Service {
		return agent.Service{Proto: "tcp", Port: port, Open: open, Unit: unit}
	}
	list := []agent.Service{service(22, true, "ssh.service"), service(3306, true, "mariadb.service"), service(5432, false, "postgresql@17-main.service"), service(6379, true, "container"),
		service(2375, true, "docker.service"), service(2376, true, "docker.service"), {Proto: "udp", Port: 3306, Open: true}}
	got := ""
	for _, f := range openDatabases(list) {
		got += fmt.Sprintf("%s:%s:%d ", f.Rule, f.Pkg, f.Sev)
	}
	if got != "HST-005:3306/tcp:3 HST-005:6379/tcp:3 HST-006:2375/tcp:4 " {
		t.Error(got)
	}
	n := Normalized{Rules: map[string]Rule{}}
	if on := n.addServices(nil); len(on) > 0 || !strings.Contains(n.Note, "did not examine the open ports") || source("hardening", "", "HST-005") != "services" {
		t.Error("a missing list must not close the findings", on, n.Note)
	}
	if on := n.addServices([]agent.Service{}); len(on) != 1 || len(n.Findings) > 0 {
		t.Error(on, n.Findings)
	}
	if contentOf(agent.Report{Services: list[:1]}) == contentOf(agent.Report{Services: list[:2]}) || contentOf(agent.Report{Services: list[:1]}) != contentOf(agent.Report{Services: []agent.Service{}}) {
		t.Error("only a change of a database starts a scan")
	}

	n.addServices(list)
	if _, err := a.db.Exec("INSERT INTO targets(id,kind,name,host_id,first_seen,last_seen) VALUES(1,'host','server',0,1,1),(2,'host','other',3,1,1)"); err != nil {
		t.Fatal(err)
	}
	for i, f := range n.Findings {
		if _, err := a.db.Exec("INSERT OR IGNORE INTO rules(id,class) VALUES(?1,'hardening'); INSERT INTO findings(target_id,fp,class,rule,pkg,sev,first_seen,last_seen) VALUES(1,?2,'hardening',?1,?3,?4,?5,1)", f.Rule, f.FP, f.Pkg, f.Sev, 10+i); err != nil {
			t.Fatal(err)
		}
	}
	check := func(scope, want string) {
		t.Helper()
		l, err := a.issues(scope)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, x := range l {
			got = append(got, fmt.Sprintf("%s:%d:%s:%s", x.ID, x.Sev, x.Service, x.Ports))
		}
		if s := strings.Join(got, " | "); s != want {
			t.Errorf("issues: %q, want %q", s, want)
		}
	}
	check("", "port-1-HST-006:4:Docker API:2375/tcp | port-1-HST-005:3:2 databases:3306/tcp, 6379/tcp")
	check(" AND t.host_id=3", "")
	if _, err := a.db.Exec("UPDATE findings SET ignore_id=1 WHERE pkg='3306/tcp'; UPDATE findings SET resolved_at=1 WHERE pkg='2375/tcp'; INSERT INTO host_ratings VALUES(0,'internet','')"); err != nil {
		t.Fatal(err)
	}
	check("", "port-1-HST-005:4:Redis or Valkey:6379/tcp")
}

func settingKey(h *agent.Hardening) string {
	if h == nil {
		return "missing"
	}
	s := ""
	for _, l := range [][]agent.Setting{h.SSH, h.Kernel} {
		if l == nil {
			s += "missing "
		} else {
			s += string(rune('0'+len(l))) + " "
		}
	}
	return s
}

func TestLoginIssue(t *testing.T) {
	a, _ := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(l []agent.Service) {
		t.Helper()
		if err := a.keepUpdates(0, agent.Report{Services: l}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		list, err := a.issues("")
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, x := range list {
			got += x.ID + ":" + string(rune('0'+x.Sev)) + ":" + x.Ports
		}
		if got != want {
			t.Errorf("issues: %q, want %q", got, want)
		}
	}
	if err := os.MkdirAll(a.hostDir(0), 0o700); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'host','server',1,1)")
	exec("INSERT INTO rules(id,class) VALUES('HST-001','hardening'),('HST-002','hardening'),('HST-004','hardening')")
	exec("INSERT INTO findings(id,target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(1,1,'1','hardening','HST-001',2,1,1),(2,1,'2','hardening','HST-004',1,1,1)")
	open := []agent.Service{{Proto: "tcp", Port: 22, Open: true, Unit: "ssh.socket", Package: "openssh-server"}}
	keep(open)
	check("") // The user did not say that the internet can get to the host.
	exec("INSERT INTO host_ratings VALUES(0,'internet','')")
	check("login-1:3:22/tcp")
	keep([]agent.Service{{Proto: "tcp", Port: 22, Unit: "ssh.service", Package: "openssh-server"}})
	check("")
	keep(open)
	exec("INSERT INTO findings(id,target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(3,1,'3','hardening','HST-002',3,1,1)")
	check("login-1:4:22/tcp")
	exec("UPDATE findings SET sev=1 WHERE id IN(1,3)") // Only for some users
	check("")
	exec("UPDATE findings SET sev=2,ignore_id=1 WHERE id=1")
	check("")
}

func TestRestartFindings(t *testing.T) {
	n := Normalized{Rules: map[string]Rule{}}
	if on := n.addRestarts(nil); len(on) > 0 || !strings.Contains(n.Note, "did not examine") || source("hardening", "", "HST-007") != "restarts" {
		t.Error("a missing check must not close the findings", on, n.Note)
	}
	old := &agent.Restarts{Old: []agent.OldService{{Unit: "cron.service", Packages: []string{"libc6"}}}, Unknown: []string{"own.service"}}
	if on := n.addRestarts(old); len(on) != 1 || len(n.Findings) != 1 || n.Findings[0].Pkg != "cron.service" || !strings.Contains(n.Findings[0].Message, "libc6") || !strings.Contains(n.Note, "\n- own.service") {
		t.Error(on, n.Findings, n.Note)
	}
	first := func(f Finding) bool { return f.Class == "compromise" }
	n = Normalized{Rules: map[string]Rule{}, keep: first}
	n.addRestarts(old)
	for f, want := range map[*Finding]bool{{Class: "hardening", Rule: "HST-007", Pkg: "own.service"}: true, {Class: "hardening", Rule: "HST-007", Pkg: "good.service"}: false, {Class: "compromise"}: true, {Class: "vuln"}: false} {
		if n.keep(*f) != want {
			t.Errorf("keep %+v: %v", f, !want)
		}
	}
	seen := map[string]bool{}
	for _, r := range []*agent.Restarts{nil, {}, old} {
		seen[contentOf(agent.Report{Restarts: r})] = true
	}
	if len(seen) != 3 {
		t.Error("a change must start a scan")
	}
}
