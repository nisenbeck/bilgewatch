package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTargetTrend(t *testing.T) {
	a, h := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	noon := func(back int) int64 {
		return time.Date(now.Year(), now.Month(), now.Day()-back, 12, 0, 0, 0, now.Location()).Unix()
	}
	show := func(id int64) string {
		t.Helper()
		l, err := a.targetTrend(id, now)
		if err != nil {
			t.Fatal(err)
		}
		s := ""
		for _, d := range l {
			s += fmt.Sprintf("%s:%d/%d/%d/%d/%d ", d.Day[8:], d.Critical, d.High, d.Medium, d.Low, d.Fixable)
		}
		return strings.TrimSpace(s)
	}
	exec("INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(900,'image','a',1,1),(901,'image','b',1,1),(902,'image','c',1,1)")
	if s := show(900); s != "" {
		t.Error("a target without a scan looks safe:", s)
	}
	exec("INSERT INTO scans(target_id,status,trigger,queued_at,finished_at) VALUES(900,'failed','x',1,?),(900,'done','x',1,?)", noon(6), noon(4))
	exec("INSERT INTO rules(id,class) VALUES('CVE-1','vuln')")
	for i, f := range []struct {
		target, sev, from, to, ignored int
		fixed                          string
	}{{900, 4, 3, 1, 0, "2"}, {900, 3, 3, -1, 0, ""}, {900, 2, 0, -1, 0, ""}, {900, 1, 2, 2, 0, ""}, {900, 4, 3, -1, 1, "2"}, {901, 4, 3, -1, 0, ""}, {902, 3, 200, -1, 0, ""}} {
		end := int64(0)
		if f.to >= 0 {
			end = noon(f.to) + 60
		}
		exec("INSERT INTO findings(target_id,fp,class,rule,sev,fixed,first_seen,last_seen,resolved_at,ignore_id) VALUES(?,?,'vuln','CVE-1',?,?,?,1,?,?)", f.target, fmt.Sprint(i), f.sev, f.fixed, noon(f.from), end, f.ignored)
	}
	want := ""
	for i, n := range []string{"0/0/0/0/0", "1/1/0/0/1", "1/1/0/0/1", "0/1/0/0/0", "0/1/1/0/0"} {
		want += now.AddDate(0, 0, i-4).Format("02") + ":" + n + " "
	}
	if s := show(900); s != strings.TrimSpace(want) {
		t.Errorf("got  %s\nwant %s", s, want)
	}
	if n := len(strings.Fields(show(902))); n != 90 {
		t.Error("days:", n)
	}
	if w := call(h, "GET", "/api/targets/900", ""); !strings.Contains(w.Body.String(), `"trend":[{"day":"`+now.AddDate(0, 0, -4).Format("2006-01-02")) {
		t.Error(w.Code, w.Body)
	}
}
