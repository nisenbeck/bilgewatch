package server

import (
	"encoding/json"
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
	small, err := a.smallTrends("", now)
	if err != nil || len(small) != 0 {
		t.Error("a target without a scan looks safe:", small, err)
	}
	exec("UPDATE targets SET last_scan_at=? WHERE id IN(900,902)", noon(0))
	if small, err = a.smallTrends("", now); err != nil || len(small) != 2 || fmt.Sprint(small[900]) != "[0 2 2 1 1]" || fmt.Sprint(small[902]) != "["+strings.Repeat("1 ", 29)+"1]" {
		t.Error(small, err)
	}
	if small, err = a.smallTrends(" AND t.id=902", now); err != nil || len(small) != 1 {
		t.Error("the filter has no effect:", small, err)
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

// A click on a day in the chart shows what changed.
func TestChangesOfADay(t *testing.T) {
	a, h := testApp(t)
	now := time.Now()
	at := func(back, hour int) int64 {
		return time.Date(now.Year(), now.Month(), now.Day()-back, hour, 0, 0, 0, now.Location()).Unix()
	}
	if _, err := a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(900,'image','a',1,1); INSERT INTO rules(id,class) VALUES('CVE-1','vuln');
		INSERT INTO findings(target_id,fp,class,rule,pkg,sev,first_seen,last_seen,resolved_at,ignore_id) VALUES
		(900,'1','vuln','CVE-1','start',3,?1,1,0,0),(900,'2','vuln','CVE-1','end',3,?2-1,1,?3,0),(900,'3','vuln','CVE-1','late',3,?2,1,0,0),(900,'4','vuln','CVE-1','accepted',3,?1,1,0,7),(900,'5','vuln','CVE-1','early',3,?1-1,1,?1,0)`,
		at(3, 0), at(2, 0), at(1, 5)); err != nil {
		t.Fatal(err)
	}
	day := func(back int) string { return now.AddDate(0, 0, -back).Format("2006-01-02") }
	for q, want := range map[string]string{"came&day=" + day(3): "end start", "came&day=" + day(2): "late", "resolved&day=" + day(3): "early", "resolved&day=" + day(1): "end", "open&day=" + day(3): "start", "ignored&day=" + day(3): "accepted"} {
		w := call(h, "GET", "/api/findings?sort=pkg&target=900&state="+q, "")
		var r struct{ Items []struct{ Pkg string } }
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatal(err, w.Body)
		}
		got := []string{}
		for _, x := range r.Items {
			got = append(got, x.Pkg)
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %q, want %q", q, s, want)
		}
	}
	if w := call(h, "GET", "/api/findings?day=2026-13-01", ""); w.Code != 400 {
		t.Error(w.Code)
	}
	if w := call(h, "POST", "/api/ignores", `{"filter":"state=came&day=`+day(3)+`","number":2,"reason":"x","days":30}`); w.Code != 400 {
		t.Error("a resolved finding cannot get an exception:", w.Code, w.Body)
	}
}

func TestSelectedFindings(t *testing.T) {
	a, h := testApp(t)
	if _, err := a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(900,'image','a',1,1); INSERT INTO rules(id,class) VALUES('CVE-1','vuln');
		INSERT INTO findings(id,target_id,fp,class,rule,pkg,sev,first_seen,last_seen) VALUES(1,900,'1','vuln','CVE-1','a',3,1,1),(2,900,'2','vuln','CVE-1','b',3,1,1),(3,900,'3','vuln','CVE-1','c',3,1,1)`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"x", "1)", "1,,2", strings.Repeat("1,", maxSelected) + "1"} {
		if w := call(h, "GET", "/api/findings?id="+id, ""); w.Code != 400 {
			t.Error(id[:1], w.Code)
		}
	}
	if w := call(h, "POST", "/api/ignores", `{"filter":"target=900&id=1,3,77","number":3,"reason":"x","days":30}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"added":2`) {
		t.Fatal(w.Code, w.Body)
	}
	var log string
	if err := a.db.QueryRow("SELECT detail FROM audit ORDER BY id DESC").Scan(&log); err != nil || !strings.HasPrefix(log, "2 selected findings: CVE-1 a for a, CVE-1 c for a, ") {
		t.Error("the audit log does not name the findings:", log, err)
	}
	if l, err := rows(a.db, "SELECT pkg FROM findings WHERE ignore_id=0"); err != nil || len(l) != 1 || l[0]["pkg"] != "b" {
		t.Error("the wrong findings are accepted:", l, err)
	}
}
