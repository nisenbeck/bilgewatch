package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bilgewatch/internal/common"
)

func TestUrgentSince(t *testing.T) {
	a, _ := testApp(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := func() (n int64) {
		t.Helper()
		if err := applyIgnores(a.db, 0); err != nil {
			t.Fatal(err)
		}
		a.db.QueryRow("SELECT at FROM urgent_since WHERE finding_id=1").Scan(&n)
		return n
	}
	newly := func() (n int) {
		t.Helper()
		if err := a.db.QueryRow("SELECT COUNT(*) FROM findings f WHERE " + newlyUrgent).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec("INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'image','web:1',1,1)")
	exec("INSERT INTO rules(id,class,kev) VALUES('CVE-1','vuln',1)")
	exec("INSERT INTO findings(id,target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(1,1,'a','vuln','CVE-1',3,50,50)")
	if got := at(); got != 50 || newly() != 0 {
		t.Errorf("before the first run, the time is the one of the first scan: %d", got)
	}
	exec("UPDATE rules SET kev=0")
	if got := at(); got != 0 {
		t.Errorf("not urgent: %d", got)
	}
	start := common.Now()
	exec("UPDATE rules SET kev=1") // An old finding becomes urgent.
	if got := at(); got < start || newly() != 1 {
		t.Errorf("urgent since %d", got)
	}
	exec("UPDATE urgent_since SET at=60")
	if got := at(); got != 60 || newly() != 0 {
		t.Errorf("the time must stay: %d", got)
	}
	exec("INSERT INTO ignores(id,rule,reason,created_at,expires_at) VALUES(1,'CVE-1','x',1,?)", common.Now()+1000)
	if got := at(); got != 0 {
		t.Errorf("with an exception: %d", got)
	}
	exec("UPDATE ignores SET expires_at=2")
	if got := at(); got < start {
		t.Errorf("after the end of the exception: %d", got)
	}
}

func TestReleases(t *testing.T) {
	a, _ := testApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "trivy"):
			w.Write([]byte(`{"tag_name":"v0.100.0","published_at":"2026-12-01T00:00:00Z"}`))
		case strings.Contains(r.URL.Path, "syft"):
			w.Write([]byte(`{"tag_name":"v1.2.0"}`))
		default:
			http.Error(w, "limit", http.StatusForbidden)
		}
	}))
	defer srv.Close()
	if err := a.updateReleases(context.Background(), srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	for _, x := range otherTools {
		if err := a.setSetting("tool_"+x.name, map[string]string{"trivy": "0.99.0", "syft": "1.2.0", "grype": "1.0.0"}[x.name]); err != nil {
			t.Fatal(err)
		}
	}
	v, err := a.getTools(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false, false} {
		if x := v.(map[string]any)["tools"].([]map[string]any)[i]; x["newer"] != want {
			t.Errorf("%v", x)
		}
	}
}
