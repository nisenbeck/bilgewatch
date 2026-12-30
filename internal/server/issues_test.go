package server

import (
	"os"
	"strings"
	"testing"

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
	keep(nil)
	if w := call(h, "GET", "/api/targets/1", ""); !strings.Contains(w.Body.String(), `"services":null`) {
		t.Error("an old agent looks like a host without services:", w.Body)
	}
	if w := call(h, "GET", "/api/rules/CVE-1", ""); !strings.Contains(w.Body.String(), `"services_known":false`) {
		t.Error(w.Body)
	}
}
