package server

import (
	"testing"

	"bilgewatch/internal/common"
)

func TestUrgent(t *testing.T) {
	a, _ := testApp(t)
	a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'image','a',1,1)`)
	for i, c := range []struct {
		sev        int
		cvss, epss float64
		kev, want  bool
	}{{3, 5, 0.2, false, true}, {2, 9.2, 0.5, false, true}, {2, 8.9, 0.5, false, false}, {1, 9.8, 0.5, false, false}, {4, 9.8, 0.05, false, false}, {1, 0, 0, true, true}} {
		a.db.Exec("DELETE FROM findings")
		id := string(rune('A' + i))
		a.db.Exec("INSERT INTO rules(id,class,title,cvss,epss,kev) VALUES(?,'vuln','x',?,?,?)", id, c.cvss, c.epss, c.kev)
		if _, err := a.db.Exec("INSERT INTO findings(target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(1,'1','vuln',?,?,1,1)", id, c.sev); err != nil {
			t.Fatal(err)
		}
		n, err := row(a.db, "SELECT COUNT(*) n"+fromOpen+" AND "+urgent)
		if err != nil || n["n"] != int64(common.BoolInt(c.want)) {
			t.Errorf("%+v: %v %v", c, n, err)
		}
	}
}
