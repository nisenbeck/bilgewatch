package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bilgewatch/internal/common"
)

// These values are from RFC 6238, appendix B, with the last 6 of the 8 digits.
func TestTOTPCode(t *testing.T) {
	secret := secret32.EncodeToString([]byte("12345678901234567890"))
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totpCode(secret, at/totpStep); got != want {
			t.Errorf("%d: %s, want %s", at, got, want)
		}
	}
	step := common.Now() / totpStep
	for d, ok := range map[int64]bool{-3: false, 0: true, 3: false} {
		if got := totpMatch(secret, totpCode(secret, step+d)); (got > 0) != ok {
			t.Errorf("%d steps: %d", d, got)
		}
	}
	for _, s := range []string{"", "AAAA", "not base32!"} { // Without a secret, no code is correct.
		if totpCode(s, 1) != "" || totpMatch(s, "") != 0 || totpMatch(s, "000000") != 0 {
			t.Errorf("%q has a code", s)
		}
	}
}

func TestSecondFactor(t *testing.T) {
	a, h := testApp(t)
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := a.users.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	set("UPDATE users SET password=?", hashPassword(goodPassword))
	do := func(user, path string, in map[string]string, code int) map[string]any {
		t.Helper()
		w := call(h, "POST", path, string(must(json.Marshal(in))), "User", user)
		if w.Code != code {
			t.Fatalf("%s %v: %d %s", path, in, w.Code, w.Body)
		}
		var v map[string]any
		json.Unmarshal(w.Body.Bytes(), &v)
		return v
	}
	// The setup is necessary for each user, also for a session that exists already.
	if err := a.setSetting(requireTOTP, "1"); err != nil {
		t.Fatal(err)
	}
	for path, code := range map[string]int{"/api/summary": 403, "/api/users": 403, "/api/settings": 403, "/api/findings.csv": 403, "/%61pi/summary": 403, "/api/status": 200, "/": 200} {
		w := call(h, "GET", path, "")
		if w.Code != code || strings.Contains(w.Body.String(), `"admin":true`) || strings.Contains(w.Body.String(), "problems") {
			t.Errorf("%s before the setup: %d %s", path, w.Code, w.Body)
		}
	}
	do("nico", "/api/users", map[string]string{"name": "x", "role": "admin"}, 403)
	do("nico", "/api/password", map[string]string{"old": goodPassword, "new": "another good password"}, 403)

	if left := totpStep - common.Now()%totpStep; left < 5 {
		time.Sleep(time.Duration(left) * time.Second) // The codes below must stay valid.
	}
	do("nico", "/api/totp", map[string]string{"password": "wrong"}, 400)
	do("nico", "/api/totp/confirm", map[string]string{"code": "000000"}, 400)
	v := do("nico", "/api/totp", map[string]string{"password": goodPassword}, 200)
	secret, step := v["secret"].(string), common.Now()/totpStep
	if png, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v["image"].(string), "data:image/png;base64,")); err != nil || len(secret) != 32 || !strings.HasPrefix(string(png), "\x89PNG") {
		t.Error(err, len(secret))
	}
	// The secret is not active before the first correct code.
	if do("", "/api/login", map[string]string{"name": "nico", "password": goodPassword}, 200)["code"] != nil {
		t.Error("the second factor is active too early")
	}
	set("INSERT INTO sessions VALUES('other',1,?,?)", common.Now(), common.Now())
	do("nico", "/api/totp/confirm", map[string]string{"code": totpCode(secret, step-1)[:3] + " " + totpCode(secret, step-1)[3:]}, 200)
	var n int
	if a.users.QueryRow("SELECT COUNT(*) FROM sessions WHERE hash='other'").Scan(&n); n != 0 {
		t.Error("a different session stays valid")
	}
	if w := call(h, "GET", "/api/summary", ""); w.Code != 200 {
		t.Error("after the setup", w.Code)
	}
	do("nico", "/api/totp", map[string]string{"password": goodPassword}, 400) // The active secret does not change.
	if b := call(h, "GET", "/api/users", "").Body.String(); strings.Contains(b, secret) {
		t.Error("the secret is in the list of the users")
	}

	// The sign-in.
	login := map[string]string{"name": "nico", "password": goodPassword}
	w := call(h, "POST", "/api/login", string(must(json.Marshal(login))), "User", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"code":true`) || w.Header().Get("Set-Cookie") != "" {
		t.Error("a sign-in without a code:", w.Code, w.Body, w.Header())
	}
	do("", "/api/login", map[string]string{"name": "nico", "password": "wrong", "code": totpCode(secret, step)}, 401)
	login["code"] = totpCode(secret, step-1) // The setup used this code.
	do("", "/api/login", login, 400)
	// Of parallel requests with one code, only one succeeds.
	login["code"] = totpCode(secret, step)
	var good atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if w := call(h, "POST", "/api/login", string(must(json.Marshal(login))), "User", ""); w.Code == 200 && cookieOf(w) != "" {
				good.Add(1)
			}
		})
	}
	wg.Wait()
	if good.Load() != 1 {
		t.Error("sign-ins with one code:", good.Load())
	}
	// Wrong codes have a small limit. Then the correct code does not help.
	set("UPDATE users SET totp_step=0")
	a.tries = limiter{}
	login["code"] = "000000x"
	for i := range triesByCode + 1 {
		do("", "/api/login", login, map[bool]int{true: 400, false: 429}[i < triesByCode])
	}
	login["code"] = totpCode(secret, common.Now()/totpStep)
	do("", "/api/login", login, 429)
	if es := entries(t, a); es[len(es)-1]["action"] != factorBlocked || es[len(es)-1]["detail"] != "nico" {
		t.Error(es)
	}
	if ps, err := a.problems(0); err != nil || !strings.Contains(ps[0].Text, "Somebody knows the password of nico") {
		t.Error(ps, err)
	}
	if b := call(h, "GET", "/api/status", "", "User", "guest").Body.String(); strings.Contains(b, "knows the password") {
		t.Error("a reader sees the problem of a different user")
	}
	// There is also a limit for a day.
	for a.tries = (limiter{}); ; a.tries.clear(codeKeys("totp", 1)[0]) {
		login["code"] = "000000x"
		if w := call(h, "POST", "/api/login", string(must(json.Marshal(login))), "User", ""); w.Code == 429 {
			break
		}
		if n++; n > codesByDay {
			t.Fatal("no limit for a day")
		}
	}

	// Wrong codes in the setup do not stop the sign-in, and a reset removes the limits.
	a.tries = limiter{}
	for range triesByCode + 1 {
		call(h, "POST", "/api/totp/confirm", `{"code":"1"}`)
		a.useCode(2, "guest", "totp", "1")
	}
	login["code"] = totpCode(secret, common.Now()/totpStep)
	do("", "/api/login", login, 200)
	do("nico", "/api/users/2/code", nil, 200)
	if _, err := a.useCode(2, "guest", "totp", "1"); errors.Is(err, errTooMany) {
		t.Error("the limit stays after a reset")
	}
	set("UPDATE users SET totp_step=0")

	// To turn it off, the user needs the password and a code.
	a.tries = limiter{}
	do("nico", "/api/totp/off", map[string]string{"password": goodPassword, "code": ""}, 400)
	do("nico", "/api/totp/off", map[string]string{"password": "wrong", "code": totpCode(secret, common.Now()/totpStep)}, 400)
	do("nico", "/api/totp/off", map[string]string{"password": goodPassword, "code": totpCode(secret, common.Now()/totpStep)}, 200)
	if w := call(h, "GET", "/api/summary", ""); w.Code != 403 {
		t.Error("without the second factor", w.Code)
	}
	// A new setup can follow immediately, with a code of the same 30 seconds.
	v = do("nico", "/api/totp", map[string]string{"password": goodPassword}, 200)
	do("nico", "/api/totp/confirm", map[string]string{"code": totpCode(v["secret"].(string), common.Now()/totpStep)}, 200)
	// A reset removes the second factor too.
	a.setSetting(requireTOTP, "0")
	set("UPDATE users SET totp=?,totp_new=? WHERE id=2", secret, secret)
	do("nico", "/api/users/2/code", nil, 200)
	var left string
	if a.users.QueryRow("SELECT totp||totp_new FROM users WHERE id=2").Scan(&left); left != "" {
		t.Error("the second factor stays after a reset")
	}
	// The value is safe if the settings do not answer.
	a.db.Close()
	if !a.needsSetup(&user{}) {
		t.Error("without the database, the second factor is not necessary")
	}
}
