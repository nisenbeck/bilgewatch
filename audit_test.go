package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func entries(t *testing.T, a *App) []map[string]any {
	t.Helper()
	es, err := rows(a.db, "SELECT user,action,detail FROM audit ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// A new route that writes must not go around the role and the audit log.
func TestEachWriteRouteNeedsAnAdmin(t *testing.T) {
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatal(err)
	}
	a, h := testApp(t)
	a.cfg.Roles, a.cfg.Admins = true, []string{"nico"}
	n := 0
	for _, m := range regexp.MustCompile(`(?m)api\.Handle(?:Func)?\("([A-Z]+ )?(/[^"]*)", (.*)$`).FindAllStringSubmatch(string(src), -1) {
		method := strings.TrimSpace(m[1])
		if method == "GET" {
			continue
		}
		n++
		if method == "" || !strings.HasPrefix(m[3], "a.change(") {
			t.Errorf("%s does not use a.change", m[0])
		}
		path := strings.NewReplacer("{id}", "1", "{host}", "ghcr.io").Replace(m[2])
		for _, user := range []string{"", "guest", "Nico", "nico,guest", "nico2"} {
			if w := call(h, method, path, "{}", "X-Forwarded-User", user); w.Code != 403 {
				t.Errorf("%s %s as %q: %d", method, path, user, w.Code)
			}
		}
		if w := call(h, method, path, "{}", "X-Forwarded-User", "nico"); w.Code == 403 {
			t.Errorf("%s %s refuses the admin", method, path)
		}
	}
	if n != 12 {
		t.Errorf("%d write routes", n)
	}
	if w := call(h, "GET", "/api/tags?ref=x", "", "X-Forwarded-User", "guest"); w.Code != 403 {
		t.Error("tags:", w.Code)
	}
	for _, p := range []string{"targets", "ignores", "audit", "settings", "exclusions"} {
		if w := call(h, "GET", "/api/"+p, "", "X-Forwarded-User", "guest"); w.Code != 200 {
			t.Errorf("a reader cannot read %s: %d", p, w.Code)
		}
	}
}

func TestRemovedRoutes(t *testing.T) {
	_, h := testApp(t)
	const b = "/api/backups/bilgewatch-20200101-000000.db.gz"
	for _, r := range [][2]string{{"POST", b + "/restore"}, {"DELETE", "/api/scans"}, {"DELETE", "/api/audit"}, {"GET", b}} {
		if w := call(h, r[0], r[1], ""); w.Code < 400 && !strings.Contains(w.Body.String(), "hi") || w.Code == 500 {
			t.Errorf("%v: %d", r, w.Code)
		}
	}
}

func TestAdminsSetting(t *testing.T) {
	for v, want := range map[string]struct {
		roles bool
		n     int
	}{"": {false, 0}, "  ": {false, 0}, ",": {true, 0}, "nico, anna ,": {true, 2}} {
		t.Setenv("ADMINS", v)
		if c := loadConfig(); c.Roles != want.roles || len(c.Admins) != want.n {
			t.Errorf("%q: %v %q", v, c.Roles, c.Admins)
		}
	}
	// ADMINS="," must not make each user an admin, and also not a request without a name.
	a := &App{cfg: Config{Roles: true, UserHeader: "X-Forwarded-User"}, db: nil}
	if w := call(a.change("x", nil), "POST", "/", ""); w.Code != 403 {
		t.Error(w.Code)
	}
}

func TestAuditLog(t *testing.T) {
	a, h := testApp(t)
	a.db.Exec("INSERT INTO targets(id,kind,name,first_seen,last_seen,enabled) VALUES(1,'image','app:1',1,1,1),(2,'image','old:1',1,1,1)")
	do := func(method, path, body string, code int) {
		t.Helper()
		if w := call(h, method, path, body, "X-Forwarded-User", "nico"); w.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
	}
	do("POST", "/api/ignores", `{"rule":"CVE-1","pkg":"ssl","target":1,"reason":"not used"}`, 200)
	do("POST", "/api/ignores", `{"rule":"CVE-1","reason":" "}`, 400)
	do("POST", "/api/ignores", `{"rule":"CVE-1","target":99,"reason":"x"}`, 404)
	do("DELETE", "/api/ignores/1", "", 200)
	do("DELETE", "/api/ignores/1", "", 404)
	do("PUT", "/api/settings", `{"rescan_hours":"12","scan_secrets":"1"}`, 200)
	do("PUT", "/api/settings", `{"rescan_hours":"12"}`, 200) // No change, no entry.
	do("PATCH", "/api/targets/1", `{"enabled":false}`, 400)
	do("PATCH", "/api/targets/1", `{"enabled":false,"reason":"test system","days":30}`, 200)
	do("PATCH", "/api/targets/1", `{"enabled":true}`, 200)
	do("POST", "/api/scans", `{"target":2}`, 200)
	do("DELETE", "/api/scans/1", "", 200)
	do("DELETE", "/api/scans/1", "", 200) // It has no effect, so there is no entry.
	want := []string{"Exception added CVE-1 ssl for app:1, without an end date. Reason: not used", "Exception removed CVE-1 ssl for app:1. Reason: not used",
		"Settings changed rescan_hours: 24 → 12", "Target changed app:1: excluded until ", "Target changed app:1: included again", "Scan started old:1", "Scan canceled old:1"}
	es := entries(t, a)
	if len(es) != len(want) {
		t.Fatalf("%d entries: %v", len(es), es)
	}
	for i, e := range es {
		if got := e["action"].(string) + " " + e["detail"].(string); e["user"] != "nico" || !strings.HasPrefix(got, want[i]) {
			t.Errorf("%v, want %q", e, want[i])
		}
	}
	if w := call(h, "GET", "/api/audit", ""); !strings.Contains(w.Body.String(), "test system") {
		t.Error(w.Body)
	}
}

func TestExclusionEnds(t *testing.T) {
	a, h := testApp(t)
	a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen,enabled,excluded_reason,excluded_until) VALUES(1,'image','ended',1,1,0,'x',?),(2,'image','active',1,1,0,'y',?),(3,'image','always',1,1,0,'',0)`, now()-1, now()+900)
	a.db.Exec("INSERT INTO ignores(rule,reason,created_at,expires_at) VALUES('CVE-1','accepted',1,?),('CVE-2','accepted',1,0)", now()-1)
	if err := a.endExclusions(); err != nil {
		t.Fatal(err)
	}
	if err := a.housekeeping(); err != nil {
		t.Fatal(err)
	}
	if b := call(h, "GET", "/api/exclusions", "").Body.String(); strings.Contains(b, "ended") || !strings.Contains(b, "active") || !strings.Contains(b, "always") {
		t.Error(b)
	}
	es := entries(t, a)
	if len(es) != 2 || es[0]["detail"] != "ended" || es[0]["user"] != byItself || es[1]["detail"] != "CVE-1 for all targets. Reason: accepted" {
		t.Error(es)
	}
}
