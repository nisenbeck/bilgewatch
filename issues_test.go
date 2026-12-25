package main

import (
	"strings"
	"testing"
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
	check("attack-5:4 takeover-2:4 database-2:3 host-5:3 eol-2:2")

	// An exception and a fix have an effect immediately.
	exec("UPDATE findings SET ignore_id=1 WHERE id IN(3,8)")
	exec("UPDATE findings SET resolved_at=1 WHERE id IN(1,2,6)")
	check("database-2:3 eol-2:2")
}
