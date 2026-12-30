package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestSearch(t *testing.T) {
	a, h := testApp(t)
	if _, err := a.db.Exec(`INSERT INTO targets(id,kind,name,present,first_seen,last_seen) VALUES(900,'image','my-web',1,1,1),(901,'host','web1',1,1,1),(902,'image','web-old',0,1,1),(903,'image','a_b',1,1,1),(904,'image','axb',1,1,1);
		INSERT INTO rules(id,class,title) VALUES('CVE-2026-0001','vuln','Problem in web'),('CVE-2026-0002','vuln','Resolved in web');
		INSERT INTO findings(target_id,fp,class,rule,sev,first_seen,last_seen,resolved_at) VALUES(900,'1','vuln','CVE-2026-0001',3,1,1,0),(900,'2','vuln','CVE-2026-0002',3,1,1,5);
		INSERT INTO packages VALUES(900,'libwebp','1','debian','','','',''),(900,'webpack','1','npm','','','',''),(902,'webold','1','npm','','','','')`); err != nil {
		t.Fatal(err)
	}
	find := func(q string) string {
		t.Helper()
		w := call(h, "GET", "/api/search?q="+url.QueryEscape(q), "")
		var r struct {
			Targets, Packages []struct{ Name string }
			Rules             []struct{ ID string }
		}
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body, err)
		}
		return strings.TrimSpace(fmt.Sprint(r.Targets, r.Rules, r.Packages))
	}
	for q, want := range map[string]string{
		"web":        "[{web1} {my-web}] [{CVE-2026-0001}] [{webpack} {libwebp}]", // The start of a name is better.
		" 2026-0001": "[] [{CVE-2026-0001}] []",
		"a_b":        "[{a_b}] [] []", // No pattern of the user
		"%%":         "[] [] []",
	} {
		if got := find(q); got != want {
			t.Errorf("%q: %s, want %s", q, got, want)
		}
	}
	for _, q := range []string{"", "a", strings.Repeat("a", 101)} {
		if w := call(h, "GET", "/api/search?q="+q, ""); w.Code != 400 {
			t.Error(len(q), w.Code)
		}
	}
}
