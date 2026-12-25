package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const goodPassword = "correct horse battery"

// cookieOf returns the token that an answer sets.
func cookieOf(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		return c.Value
	}
	return ""
}

func TestNothingWithoutASession(t *testing.T) {
	a, h := testApp(t)
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range regexp.MustCompile(`(?m)api\.Handle(?:Func)?\("([A-Z]+) (/[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		n++
		path, want := strings.NewReplacer("{id}", "1", "{host}", "ghcr.io").Replace(m[2]), 401
		if path == "/" {
			want = 303
		}
		// Headers of a reverse proxy do not replace the session.
		for _, user := range []string{"", "x", "nico "} {
			if w := call(h, m[1], path, "{}", "User", user, "X-Forwarded-User", "nico", "X-Auth-User", "nico"); w.Code != want || strings.Contains(w.Body.String(), "hi") {
				t.Errorf("%s %s as %q: %d %s", m[1], path, user, w.Code, w.Body)
			}
		}
	}
	if n < 45 {
		t.Errorf("only %d routes", n)
	}
	for _, p := range []string{"/index.html", "/app.js", "/login.html", "/login/", "/fonts", "/style.css/../app.js", "//api/status", "/api/login", "/x"} {
		if w := call(h, "GET", p, "", "User", ""); w.Code == 200 || strings.Contains(w.Body.String(), "hi") {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	// Old sessions are not valid, also if the page asks for the status all the time.
	for _, c := range []struct {
		created, seen int64
		code          int
	}{{0, 0, 200}, {sessionDays*86400 + 1, 0, 401}, {idleHours*3600 + 60, idleHours*3600 + 1, 401}, {idleHours * 3600, idleHours*3600 - 60, 200}} {
		a.users.Exec("UPDATE sessions SET created_at=?,seen_at=?", now()-c.created, now()-c.seen)
		for range 2 {
			if w := call(h, "GET", "/api/status", ""); w.Code != c.code {
				t.Errorf("%+v: %d", c, w.Code)
			}
		}
	}
	var seen int64
	a.users.QueryRow("SELECT seen_at FROM sessions WHERE user_id=1").Scan(&seen)
	if now()-seen < 3600 {
		t.Error("the status request kept the session")
	}
	if call(h, "GET", "/api/settings", ""); a.users.QueryRow("SELECT seen_at FROM sessions WHERE user_id=1").Scan(&seen) != nil || now()-seen > 5 {
		t.Error("a click did not keep the session")
	}
}

func TestSignIn(t *testing.T) {
	a, h := testApp(t)
	a.cfg.AllowedHosts = []string{"b.example.org"}
	if _, err := a.users.Exec("UPDATE users SET password=? WHERE id=1", hashPassword(goodPassword)); err != nil {
		t.Fatal(err)
	}
	try := func(name, password string, hdr ...string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"name": name, "password": password})
		return call(h, "POST", "/api/login", string(b), append([]string{"User", ""}, hdr...)...)
	}
	w := try(" Nico", goodPassword)
	token := cookieOf(w)
	if w.Code != 200 || len(token) < 50 {
		t.Fatal(w.Code, w.Body)
	}
	if c := w.Header().Get("Set-Cookie"); !strings.HasPrefix(c, "session=") || !strings.Contains(c, "HttpOnly") || !strings.Contains(c, "SameSite=Lax") {
		t.Error(c)
	}
	if c := try("nico", goodPassword, "Host", "b.example.org").Header().Get("Set-Cookie"); !strings.HasPrefix(c, "__Host-session=") || !strings.Contains(c, "Secure") || !strings.Contains(c, "Path=/;") {
		t.Error(c)
	}
	// On a real host name, the cookie without the prefix has no effect: a different subdomain could set it.
	if w := call(h, "GET", "/api/status", "", "User", "", "Cookie", "session="+token, "Host", "b.example.org"); w.Code != 401 {
		t.Error("cookie without the prefix", w.Code)
	}
	if w := call(h, "GET", "/api/status", "", "User", token); w.Code != 200 || !strings.Contains(w.Body.String(), `"user":"nico"`) || !strings.Contains(w.Body.String(), `"admin":true`) {
		t.Error(w.Code, w.Body)
	}
	if w := call(h, "POST", "/api/login", `{}`, "User", "", "Sec-Fetch-Site", "cross-site"); w.Code != 403 {
		t.Error("login from a different site", w.Code)
	}
	if w := call(h, "POST", "/api/logout", "", "User", token); w.Code != 200 {
		t.Error(w.Code)
	}
	if w := call(h, "GET", "/api/status", "", "User", token); w.Code != 401 {
		t.Error("the session is valid after the sign-out", w.Code)
	}
	var n int
	if a.users.QueryRow("SELECT COUNT(*) FROM sessions WHERE hash=?", token).Scan(&n); n != 0 {
		t.Error("the token itself is in the database")
	}

	// The answer does not show if a user exists. "guest" has no password.
	want := try("nico", "wrong").Body.String()
	for _, c := range [][2]string{{"nobody", goodPassword}, {"guest", ""}, {"guest", "A"}, {"nico", ""}, {"nico", goodPassword + " "}, {"' OR 1=1 --", "x"}, {"nico", strings.Repeat("x", 5000)}} {
		if w := try(c[0], c[1]); w.Code != 401 || w.Body.String() != want {
			t.Errorf("%.40q: %d %s", c, w.Code, w.Body)
		}
	}
	// One address has a limit, and the first addresses of the header do not change it.
	for i := range triesByIP + 5 {
		w := try("nico", "wrong", "X-Forwarded-For", strings.Repeat("9", i%3+1)+", 192.0.2.50")
		if want := map[bool]int{true: 401, false: 429}[i < triesByIP]; w.Code != want {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	if w := try("nico", goodPassword, "X-Forwarded-For", "192.0.2.50"); w.Code != 429 {
		t.Error("the limit does not stop the correct password", w.Code)
	}
	if w := try("nico", goodPassword, "X-Forwarded-For", "192.0.2.51"); w.Code != 200 {
		t.Error("a different address", w.Code)
	}
	// Many addresses together have a limit for each name.
	for _, name := range []string{"nico", "nobody"} {
		blocked := 0
		for i := range triesByName + 5 {
			if try(name, "wrong", "X-Forwarded-For", "198.51.100."+string(rune('0'+i%10))+string(rune('0'+i/10))).Code == 429 {
				blocked++
			}
		}
		if blocked == 0 {
			t.Error("no limit for", name)
		}
	}
	if es := entries(t, a); es[len(es)-1]["action"] != "Sign-in blocked" || strings.Contains(string(must(json.Marshal(es))), "nobody") {
		t.Error(es)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestUserLife(t *testing.T) {
	a, h := testApp(t)
	do := func(user, method, path, body string, code int) map[string]any {
		t.Helper()
		w := call(h, method, path, body, "User", user)
		if w.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var v map[string]any
		json.Unmarshal(w.Body.Bytes(), &v)
		return v
	}
	for _, b := range []string{`{"name":"anna","role":"root"}`, `{"name":"","role":"admin"}`, `{"name":"(automatic)","role":"admin"}`, `{"name":"an na","role":"admin"}`, `{"name":"nico","role":"reader"}`, `{"name":"NICO","role":"reader"}`} {
		do("nico", "POST", "/api/users", b, 400)
	}
	code := do("nico", "POST", "/api/users", `{"name":"Anna","role":"reader"}`, 200)["code"].(string)
	var id string
	if err := a.users.QueryRow("SELECT id FROM users WHERE name='anna'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	set := func(code, password string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"code": code, "password": password})
		return call(h, "POST", "/api/code", string(b), "User", "")
	}
	for _, p := range []string{"short", "aaaaaaaaaaaaaaaaaaaaaa", "this is anna and more", strings.Repeat("abcdefgh", 40)} {
		if w := set(code, p); w.Code != 400 {
			t.Errorf("%.30q: %d", p, w.Code)
		}
	}
	for _, c := range []string{"", " ", "X", hashOf(code)} {
		if w := set(c, goodPassword); w.Code != 401 {
			t.Errorf("code %q: %d", c, w.Code)
		}
	}
	w := set(strings.ToLower(code)+" ", goodPassword)
	anna := cookieOf(w)
	if w.Code != 200 || anna == "" {
		t.Fatal(w.Code, w.Body)
	}
	if w := set(code, goodPassword+"2"); w.Code != 401 {
		t.Error("a code is valid two times", w.Code)
	}
	do(anna, "GET", "/api/findings", "", 200)
	do(anna, "GET", "/api/users", "", 403)
	do(anna, "POST", "/api/users/1/code", "", 403)

	// The own password. The session of a different browser ends.
	other := cookieOf(call(h, "POST", "/api/login", `{"name":"anna","password":"`+goodPassword+`"}`, "User", ""))
	do(anna, "POST", "/api/password", `{"old":"wrong","new":"another good password"}`, 400)
	do(anna, "POST", "/api/password", `{"old":"`+goodPassword+`","new":"short"}`, 400)
	do(anna, "POST", "/api/password", `{"old":"`+goodPassword+`","new":"another good password"}`, 200)
	do(other, "GET", "/api/status", "", 401)
	do(anna, "GET", "/api/status", "", 200)

	// A new role is active immediately. An admin cannot change the own account, so one admin always stays.
	do("nico", "PATCH", "/api/users/"+id, `{"role":"admin"}`, 200)
	do(anna, "GET", "/api/users", "", 200)
	do("nico", "PATCH", "/api/users/"+id, `{"role":"boss"}`, 400)
	for _, r := range [][3]string{{"PATCH", "/api/users/1", `{"role":"reader"}`}, {"DELETE", "/api/users/1", ""}, {"POST", "/api/users/1/code", ""}} {
		do("nico", r[0], r[1], r[2], 400)
	}
	if b := call(h, "GET", "/api/users", "").Body.String(); strings.Contains(b, "argon2id") || strings.Contains(b, hashOf(code)) {
		t.Error("a hash is in the list of the users")
	}

	// A reset ends the password and the sessions.
	code = do("nico", "POST", "/api/users/"+id+"/code", "", 200)["code"].(string)
	do(anna, "GET", "/api/status", "", 401)
	if w := call(h, "POST", "/api/login", `{"name":"anna","password":"another good password"}`, "User", ""); w.Code != 401 {
		t.Error("the old password is valid after a reset", w.Code)
	}
	a.users.Exec("UPDATE users SET code_until=? WHERE name='anna'", now()-1)
	if w := set(code, goodPassword); w.Code != 401 {
		t.Error("an old code is valid", w.Code)
	}
	code = do("nico", "POST", "/api/users/"+id+"/code", "", 200)["code"].(string)
	anna = cookieOf(set(code, goodPassword))
	do("nico", "DELETE", "/api/users/"+id, "", 200)
	do(anna, "GET", "/api/status", "", 401)
	do("nico", "DELETE", "/api/users/"+id, "", 404)

	want := []string{"nico User added", "anna Password set with a one-time code", "anna Signed in", "anna Password changed", "nico Role changed", "nico Password reset", "nico Password reset", "anna Password set with a one-time code", "nico User deleted"}
	es := entries(t, a)
	if len(es) != len(want) {
		t.Fatal(es)
	}
	for i, e := range es {
		if got := e["user"].(string) + " " + e["action"].(string); got != want[i] {
			t.Errorf("%q, want %q", got, want[i])
		}
	}
}

func TestAdminCommand(t *testing.T) {
	c := Config{DataDir: t.TempDir(), AllowedHosts: []string{"b.example.org"}}
	if adminCommand(c, []string{"nico"}, &bytes.Buffer{}) == nil {
		t.Error("the command works without a database")
	}
	db, err := openDB(filepath.Join(c.DataDir, "bilgewatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, err := openUsers(c.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	if st, err := os.Stat(filepath.Join(c.DataDir, "users.db")); err != nil || st.Mode().Perm() != 0o600 {
		t.Error(st, err)
	}
	for _, args := range [][]string{nil, {""}, {"a b"}, {"a", "b"}, {"--help"}} {
		if adminCommand(c, args, &bytes.Buffer{}) == nil {
			t.Errorf("%q is not refused", args)
		}
	}
	if err := testUsers(users); err != nil {
		t.Fatal(err)
	}
	// The reader "guest" becomes an admin, and the old session ends.
	var out bytes.Buffer
	if err := adminCommand(c, []string{"Guest"}, &out); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`https://b\.example\.org/login#code=([A-Z2-7]{26})\n`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatal(out.String())
	}
	var role, code string
	var sessions int
	if err := users.QueryRow("SELECT role,code,(SELECT COUNT(*) FROM sessions WHERE user_id=2) FROM users WHERE id=2").Scan(&role, &code, &sessions); err != nil || role != "admin" || code != hashOf(m[1]) || sessions != 0 {
		t.Error(err, role, code, sessions)
	}
	if es := entries(t, &App{db: db}); len(es) != 1 || es[0]["user"] != byCommand || strings.Contains(es[0]["detail"].(string), m[1]) {
		t.Error(es)
	}
}

func TestClientAddress(t *testing.T) {
	for v, want := range map[string]string{"": "10.0.0.9", "1.2.3.4": "1.2.3.4", "6.6.6.6, 1.2.3.4": "1.2.3.4", "x": "10.0.0.9", "2001:db8:1:2:3::4": "2001:db8:1:2::/64", "::ffff:1.2.3.4": "1.2.3.4"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.9:1"
		if v != "" {
			r.Header.Set("X-Forwarded-For", v)
		}
		if got := clientOf(r); got != want {
			t.Errorf("%q: %q", v, got)
		}
	}
	// A client can also send the header a second time.
	r := httptest.NewRequest("GET", "/", nil)
	r.Header["X-Forwarded-For"] = []string{"6.6.6.6", "1.2.3.4"}
	if got := clientOf(r); got != "1.2.3.4" {
		t.Error(got)
	}
}
