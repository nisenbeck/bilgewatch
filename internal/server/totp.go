package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bilgewatch/internal/common"

	"rsc.io/qr"
)

// The second factor is a code from an app, as in RFC 6238: SHA-1, 6 digits and 30 seconds. All usual apps support these values.

const (
	totpStep      = 30
	triesByCode   = 5  // Wrong codes in tryMinutes. Only a person with the correct password gets to this point.
	codesByDay    = 20 // Without this limit, a person with the password finds a correct code in some months.
	requireTOTP   = "require_totp"
	factorBlocked = "Second factor blocked, the password was correct"
	setupMessage  = "Set up the second factor first."
)

var secret32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpCode(secret string, step int64) string {
	key, err := secret32.DecodeString(secret)
	if err != nil || len(key) < 16 {
		return ""
	}
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	i := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[i:])&0x7fffffff%1_000_000)
}

// totpMatch returns the time step of a correct code, or 0. The clock of a phone can be 30 seconds wrong.
func totpMatch(secret, code string) (step int64) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	for t := common.Now()/totpStep - 1; t <= common.Now()/totpStep+1; t++ {
		if want := totpCode(secret, t); want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			step = t
		}
	}
	return step
}

// codeKeys are the keys of the two limits. The setup counts alone: a stolen session must not stop the sign-in.
func codeKeys(column string, id int64) []string {
	return []string{fmt.Sprintf("%s %d", column, id), fmt.Sprintf("%s day %d", column, id)}
}

// useCode examines a code of the user and returns the secret. Each code is valid one time. column is "totp", or "totp_new" during the setup.
func (a *App) useCode(id int64, name, column, code string) (string, error) {
	keys := codeKeys(column, id)
	ok, last := a.tries.take(keys[0], triesByCode, tryTime)
	if !ok {
		return "", errTooMany
	}
	ok, lastDay := a.tries.take(keys[1], codesByDay, 24*time.Hour)
	if !ok {
		return "", common.Fail(429, "There were too many wrong codes today. An admin can reset your account.")
	}
	var secret string
	if err := a.users.QueryRow("SELECT "+column+" FROM users WHERE id=?", id).Scan(&secret); err != nil {
		return "", err
	}
	if step := totpMatch(secret, code); step > 0 {
		n, err := affected(a.users.Exec("UPDATE users SET totp_step=? WHERE id=? AND totp_step<? AND "+column+"=?", step, id, step, secret))
		if err != nil {
			return "", err
		}
		if n == 1 {
			a.tries.giveBack(keys[0])
			a.tries.giveBack(keys[1])
			return secret, nil
		}
	}
	if (last || lastDay) && column == "totp" {
		if err := a.audit(byItself, factorBlocked, name); err != nil {
			return "", err
		}
	}
	return "", bad("The code is not correct. Each code is valid one time. If the code is new, compare the clock of your phone.")
}

// checkOwn examines the present password of the user who asks. A person at an open computer must not find it with many attempts.
func (a *App) checkOwn(r *http.Request, password string) (stored string, err error) {
	u := current(r)
	if ok, _ := a.tries.take("own "+u.Name, triesByIP, tryTime); !ok {
		return "", errTooMany
	}
	if err := a.users.QueryRow("SELECT password FROM users WHERE id=?", u.ID).Scan(&stored); err != nil {
		return "", err
	}
	if !passwordIs(stored, password) {
		return "", bad("The present password is not correct.")
	}
	a.tries.giveBack("own " + u.Name)
	return stored, nil
}

// postTOTP makes a new secret. It becomes active with the first correct code.
func (a *App) postTOTP(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Password string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	done, err := hashTurn(r)
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := a.checkOwn(r, in.Password); err != nil {
		return nil, err
	}
	key := make([]byte, 20)
	rand.Read(key)
	secret, u := secret32.EncodeToString(key), current(r)
	// The time step belongs to the old secret. A new secret starts without one.
	n, err := affected(a.users.Exec("UPDATE users SET totp_new=?,totp_step=0 WHERE id=? AND totp=''", secret, u.ID))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, bad("The second factor is on already.")
	}
	label := url.PathEscape("Bilgewatch:" + u.Name + "@" + hostOf(r))
	image, err := qr.Encode("otpauth://totp/"+label+"?issuer=Bilgewatch&secret="+secret, qr.M)
	if err != nil {
		return nil, err
	}
	return map[string]string{"secret": secret, "image": "data:image/png;base64," + base64.StdEncoding.EncodeToString(image.PNG())}, nil
}

func (a *App) postTOTPConfirm(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Code string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	u := current(r)
	secret, err := a.useCode(u.ID, u.Name, "totp_new", in.Code)
	if err != nil {
		return nil, err
	}
	n, err := affected(a.users.Exec("UPDATE users SET totp=totp_new,totp_new='' WHERE id=? AND totp='' AND totp_new=?", u.ID, secret))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, bad("Start the setup of the second factor again.")
	}
	if _, err := a.users.Exec("DELETE FROM sessions WHERE user_id=? AND hash<>?", u.ID, u.session); err != nil {
		return nil, err
	}
	return okay, a.audit(u.Name, "Second factor on", "By the user")
}

// postTOTPOff needs the password and a code. With a lost phone, an admin or the command on the server helps.
func (a *App) postTOTPOff(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Password, Code string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	done, err := hashTurn(r)
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := a.checkOwn(r, in.Password); err != nil {
		return nil, err
	}
	u := current(r)
	if _, err := a.useCode(u.ID, u.Name, "totp", in.Code); err != nil {
		return nil, err
	}
	if _, err := a.users.Exec("UPDATE users SET totp='' WHERE id=?", u.ID); err != nil {
		return nil, err
	}
	if _, err := a.users.Exec("DELETE FROM sessions WHERE user_id=? AND hash<>?", u.ID, u.session); err != nil {
		return nil, err
	}
	return okay, a.audit(u.Name, "Second factor off", "By the user")
}

// needsSetup is true if the user must first set up the second factor. Until then, the session opens only these addresses.
func (a *App) needsSetup(u *user) bool { return !u.TOTP && a.setting(requireTOTP) != "0" }

var duringSetup = map[string]bool{"/api/totp": true, "/api/totp/confirm": true, "/api/logout": true}

func setupOnly(u *user, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/status":
			handle(func(http.ResponseWriter, *http.Request) (any, error) {
				return map[string]any{"user": u.Name, "admin": false, "setup": true}, nil
			})(w, r)
		case strings.HasPrefix(r.URL.Path, "/api") && !duringSetup[r.URL.Path]:
			handle(func(http.ResponseWriter, *http.Request) (any, error) { return nil, common.Fail(403, setupMessage) })(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
