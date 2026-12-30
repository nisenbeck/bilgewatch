package server

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/agent"
)

func TestIssues(t *testing.T) {
	a, _ := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		list, err := a.issues("")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, x := range list {
			got = append(got, x.ID+":"+string(rune('0'+x.Sev)))
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("issues: %q, want %q", s, want)
		}
	}
	exec(`INSERT INTO targets(id,kind,name,image_name,running,exposed,first_seen,last_seen) VALUES(1,'image','web:1','',1,1,1,1),(2,'container','web','web:1',1,1,1,1),
		(3,'image','app:1','',1,0,1,1),(4,'container','app','app:1',1,0,1,1),(5,'host','server','',0,0,1,1)`)
	exec("INSERT INTO reach VALUES(2,2,''),(4,1,'')")
	exec("INSERT INTO rules(id,class,kev,epss) VALUES('CVE-1','vuln',1,0),('CVE-2','vuln',0,0),('CTR-002','container',0,0),('CTR-006','container',0,0),('IOC-003','compromise',0,0),('key','secret',0,0)")
	finding := func(id, target int, class, rule, fixed string, sev int) {
		t.Helper()
		exec("INSERT INTO findings(id,target_id,fp,class,rule,fixed,sev,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,1)", id, target, id, class, rule, fixed, sev, id*10)
	}
	check("")
	finding(1, 1, "vuln", "CVE-2", "2", 4)
	check("entry-2:3")
	finding(2, 1, "vuln", "CVE-1", "", 3)
	check("entry-2:4")
	finding(3, 2, "container", "CTR-002", "", 4)
	check("takeover-2:4")
	list, _ := a.issues("")
	if len(list) == 1 && (list[0].Since != 30 || len(list[0].Evidence) != 2 || list[0].Evidence[0].TargetID != 1) {
		t.Errorf("the issue is not correct: %+v", list[0])
	}

	// A local port is only possibly open, until the user decides.
	finding(4, 3, "vuln", "CVE-1", "2", 4)
	finding(5, 3, "secret", "key", "", 3)
	check("takeover-2:4 entry-4:3 secret-4:2")
	if err := a.setReach(4, "internal"); err != nil {
		t.Fatal(err)
	}
	check("takeover-2:4")
	if err := a.setReach(4, "public"); err != nil {
		t.Fatal(err)
	}
	check("takeover-2:4 entry-4:4 secret-4:3")
	exec("UPDATE targets SET running=0 WHERE id=4")
	check("takeover-2:4")

	finding(6, 5, "vuln", "CVE-1", "", 4) // No fix, so there is nothing to install.
	finding(7, 2, "container", "CTR-006", "", 2)
	check("takeover-2:4")
	exec("UPDATE findings SET fixed='2' WHERE id=6")
	exec("UPDATE findings SET sev=3 WHERE id=7")
	finding(8, 5, "compromise", "IOC-003", "", 3)
	exec("UPDATE targets SET eol=1 WHERE id=1")
	check("attack-5:4 takeover-2:4 database-2:3 host-5:3")

	// An exception and a fix have an effect immediately.
	exec("UPDATE findings SET ignore_id=1 WHERE id IN(3,8)")
	exec("UPDATE findings SET resolved_at=1 WHERE id IN(1,2,6)")
	check("database-2:3 eol-2:2")
}

// A service of a host with an open port has the same rules as a container with an open port.
func TestServiceIssues(t *testing.T) {
	a, h := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(l []agent.Service) {
		t.Helper()
		if err := os.MkdirAll(a.hostDir(0), 0o700); err != nil {
			t.Fatal(err)
		}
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
		got := []string{}
		for _, x := range list {
			got = append(got, x.ID+":"+string(rune('0'+x.Sev))+":"+x.Ports)
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("issues: %q, want %q", s, want)
		}
	}
	exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'host','server',1,1)`)
	exec("INSERT INTO packages VALUES(1,'openssh-server','1','debian','','','','openssh'),(1,'nginx','1','debian','','','','')")
	exec("INSERT INTO rules(id,class,kev) VALUES('CVE-1','vuln',1),('CVE-2','vuln',0),('CVE-3','vuln',1),('CVE-4','vuln',1)")
	exec("INSERT INTO vectors VALUES('CVE-3','L')")
	exec(`INSERT INTO findings(id,target_id,fp,class,rule,pkg,eco,fixed,sev,first_seen,last_seen) VALUES(1,1,'1','vuln','CVE-1','openssh','debian','2',3,10,1),
		(2,1,'2','vuln','CVE-2','nginx','debian','2',4,20,1),(3,1,'3','vuln','CVE-3','nginx','debian','',4,30,1)`)

	if w := call(h, "GET", "/api/targets/1", ""); !strings.Contains(w.Body.String(), `"services":null`) {
		t.Error("an old agent looks like a host without services:", w.Body)
	}
	check("host-1:3:") // Not examined: only the urgent CVE with a fix counts, as before.
	keep([]agent.Service{{Proto: "tcp", Port: 22, Unit: "ssh.service", Package: "openssh-server"}})
	check("host-1:3:") // Only this server can open the port.
	open := []agent.Service{{Proto: "tcp", Port: 2222, Open: true, Package: "openssh-server"}, {Proto: "tcp", Port: 22, Open: true, Package: "openssh-server"},
		{Proto: "tcp", Port: 80, Open: true, Package: "nginx"}, {Proto: "tcp", Port: 81, Open: true}}
	keep(open)
	// The issue of the service replaces the general issue of the host. A local CVE gives no way in.
	check("service-1-openssh:4:22/tcp, 2222/tcp service-1-nginx:3:80/tcp")
	exec("INSERT INTO findings(id,target_id,fp,class,rule,pkg,eco,fixed,sev,first_seen,last_seen) VALUES(4,1,'4','vuln','CVE-4','bash','debian','2',3,1,1)")
	check("service-1-openssh:4:22/tcp, 2222/tcp service-1-nginx:3:80/tcp host-1:3:")
	exec("INSERT INTO host_ratings VALUES(0,'internal','')")
	check("service-1-openssh:3:22/tcp, 2222/tcp service-1-nginx:2:80/tcp host-1:2:")

	w := call(h, "GET", "/api/rules/CVE-1", "")
	if !strings.Contains(w.Body.String(), `"ports":"22/tcp, 2222/tcp"`) || !strings.Contains(w.Body.String(), `"services_known":true`) {
		t.Error(w.Code, w.Body)
	}
	if w := call(h, "GET", "/api/targets/1", ""); !strings.Contains(w.Body.String(), `"port":2222`) {
		t.Error(w.Body)
	}
	if w := call(h, "GET", "/api/targets/1", ""); !strings.Contains(w.Body.String(), `"services_at":0`) {
		t.Error(w.Body)
	}
	// The check does not work anymore: the issues stay, and the page tells the age of the list.
	keep(nil)
	at := a.readUpdates(0).ServicesAt
	keep(nil)
	check("service-1-openssh:3:22/tcp, 2222/tcp service-1-nginx:2:80/tcp host-1:2:")
	if w := call(h, "GET", "/api/targets/1", ""); at < 2 || !strings.Contains(w.Body.String(), fmt.Sprintf(`"services_at":%d`, at)) || !strings.Contains(w.Body.String(), `"port":2222`) {
		t.Error(at, w.Body)
	}
	if w := call(h, "GET", "/api/rules/CVE-1", ""); !strings.Contains(w.Body.String(), `"services_known":false`) {
		t.Error(w.Body)
	}
}

// A host can send 50000 packages with one name and 500 services from it. This must not block the server.
func TestManyPackagesOfAService(t *testing.T) {
	a, _ := testApp(t)
	if err := os.MkdirAll(a.hostDir(0), 0o700); err != nil {
		t.Fatal(err)
	}
	l := []agent.Service{}
	for i := range 500 {
		l = append(l, agent.Service{Proto: "tcp", Port: i + 1, Open: true, Package: "x"})
	}
	if err := a.keepUpdates(0, agent.Report{Services: l}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'host','server',1,1);
		INSERT INTO rules(id,class,kev) VALUES('CVE-1','vuln',1);
		WITH n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<50000) INSERT INTO packages SELECT 1,'x',i,'debian','','','','s'||i FROM n;
		WITH n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<20000) INSERT INTO findings(target_id,fp,class,rule,pkg,eco,sev,first_seen,last_seen) SELECT 1,i,'vuln','CVE-1','s'||i,'debian',3,1,1 FROM n`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	list, err := a.exposedServices("")
	if err != nil || len(list) != 20000 || list[0].ports != "1/tcp, 2/tcp, 3/tcp, 4/tcp, 5/tcp and 495 more" {
		t.Fatal(len(list), err)
	}
	f := []map[string]any{{"kind": "host", "host_id": int64(0), "target_id": int64(1), "eco": "debian", "pkg": "s7"}}
	if err := a.addPorts(f); err != nil || f[0]["ports"] != list[0].ports {
		t.Error(f, err)
	}
	if d := time.Since(start); d > 20*time.Second { // Usually 1 second
		t.Error("too slow:", d)
	}
}

// The issues read only some findings. If a condition in issueNumbers gets no findings from issueFindings, an issue is missing.
func TestIssueFindings(t *testing.T) {
	a, _ := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO ignores(id,rule,reason,created_at) VALUES(1,'x','x',1)")
	pick := func(i, step int, l ...any) any { return l[i/step%len(l)] }
	classes := []string{"vuln", "vuln", "compromise", "secret", "container", "misconfig", "hardening"}
	for i := range 24 {
		exec("INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(?,'image',?,1,1)", 500+i, fmt.Sprint("t", i))
	}
	// Two thirds of the rules are for a CVE, with all combinations of known attacks, probability and score.
	n := 0
	for i := range 12 {
		for c, class := range classes {
			rule := fmt.Sprintf("R-%d-%d", i, c)
			if class == "container" {
				rule = fmt.Sprintf("CTR-%03d", i+1)
			}
			if class == "hardening" {
				rule = fmt.Sprintf("HST-%03d", i+1)
			}
			exec("INSERT INTO rules(id,class,kev,epss,cvss) VALUES(?,?,?,?,?)", rule, class, pick(i, 1, 0, 1), pick(i, 2, 0.05, 0.1, 0.9), pick(i, 6, 5, 9.5))
			exec("INSERT INTO vectors VALUES(?,?)", rule, pick(i, 1, "N", "L", "A"))
			for sev := range 5 {
				for v := range 6 { // Closed, accepted, and with or without a fix
					n++
					exec("INSERT INTO findings(target_id,fp,class,rule,sev,fixed,resolved_at,ignore_id,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,1)",
						500+n*7%24, fmt.Sprint(n), class, rule, sev, pick(v, 1, "", "2"), pick(v, 2, 0, 0, 5), pick(v, 3, 0, 1), n)
				}
			}
		}
	}
	all := strings.Replace(issueNumbers, issueFindings, "WITH hit AS (SELECT f.id FROM findings f WHERE 1=1"+open+")", 1)
	read := func(q string) string {
		t.Helper()
		l, err := rows(a.db, q)
		if err != nil {
			t.Fatal(err)
		}
		s := ""
		for _, x := range l {
			for _, k := range []string{"signs", "urgent", "urgent_fix", "critical", "secrets", "control", "db"} {
				if x[k] != int64(0) { // A target without a number gives no issue.
					s += fmt.Sprintln(x["target_id"], k, x[k], x[k+"_at"])
				}
			}
		}
		return s
	}
	want := read(all)
	for _, k := range []string{" signs ", " urgent ", " urgent_fix ", " critical ", " secrets ", " control ", " db "} {
		if !strings.Contains(want, k) {
			t.Errorf("the test has no case for%s", k)
		}
	}
	if got := read(issueNumbers); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
