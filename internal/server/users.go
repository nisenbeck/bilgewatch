package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"bilgewatch/internal/common"

	"golang.org/x/crypto/argon2"
)

// The users, their password hashes and their sessions are in a file of their own. Thus they are not in a backup,
// and a restore cannot bring back a user that an admin deleted. Version 1.0.0 made these tables, so they stay as they
// are. Each later change is a new step at the end of userSteps.
const firstUsers = 1

var userSteps = []string{}

const usersSchema = `
CREATE TABLE IF NOT EXISTS users(
	id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL CHECK(role IN('admin','reader')),
	password TEXT NOT NULL DEFAULT '',                                      -- Empty: only the code opens the account.
	code TEXT NOT NULL DEFAULT '', code_until INTEGER NOT NULL DEFAULT 0,   -- The hash of the one-time code
	created_at INTEGER NOT NULL, created_by TEXT NOT NULL, last_login INTEGER NOT NULL DEFAULT 0,
	totp TEXT NOT NULL DEFAULT '', totp_new TEXT NOT NULL DEFAULT '',       -- The secret of the second factor, and the one that waits for its first code
	totp_step INTEGER NOT NULL DEFAULT 0);                                  -- The time of the last code, because a code is valid one time
CREATE TABLE IF NOT EXISTS sessions(
	hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_at INTEGER NOT NULL, seen_at INTEGER NOT NULL);
`

const (
	sessionDays = 7  // The longest time of a session.
	idleHours   = 12 // A session without a click ends after this time.
	codeHours   = 24
	minPassword = 15 // NIST SP 800-63B, for a password without a second factor.
	maxPassword = 200

	tryMinutes  = 15
	tryTime     = tryMinutes * time.Minute
	triesByIP   = 20 // Wrong attempts in tryMinutes
	triesByName = 50 // Higher, because a stranger can use these attempts to lock out a user.
)

// The name must not look like byItself or byCommand in the audit log.
var userName = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

type user struct {
	ID         int64
	Name, Role string
	TOTP       bool
	session    string // The hash of the token
}

type userKey struct{}

// openUsers opens the file with the users. SQLite gives the additional files the same rights.
func openUsers(dataDir string) (*sql.DB, error) {
	path := filepath.Join(dataDir, "users.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	// secure_delete overwrites an old hash in the file.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	// Version 1.0.0 made this file without a number.
	unlock, err := lockFolder(path)
	if err != nil {
		db.Close()
		return nil, err
	}
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err == nil && version == 0 {
		_, err = db.Exec(fmt.Sprintf("BEGIN IMMEDIATE;%sPRAGMA user_version=%d;COMMIT", usersSchema, firstUsers))
	}
	unlock()
	if err == nil {
		err = prepareDB(db, path, firstUsers, "", userSteps)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// ---- Passwords ----

// These are the values that RFC 9106 recommends for a computer without much free memory.
const (
	hashTime, hashMemory, hashThreads = 3, 64 << 10, 4
	hashPrefix                        = "argon2id$3$65536$4$"
)

// Each hash needs 64 MB. More than two at the same time would let a stranger fill the memory, and a long queue would
// let a stranger stop the sign-in of all users.
var hashSlots, hashQueue = make(chan struct{}, 2), make(chan struct{}, 20)

// hashTurn waits until this request can calculate a hash. The caller must call done.
func hashTurn(r *http.Request) (done func(), err error) {
	busy := common.Fail(503, "Too many persons sign in at this time. Try again in some seconds.")
	select {
	case hashQueue <- struct{}{}:
	default:
		return nil, busy
	}
	select {
	case hashSlots <- struct{}{}:
		return func() { <-hashSlots; <-hashQueue }, nil
	case <-r.Context().Done():
		<-hashQueue
		return nil, busy
	}
}

func argon(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, hashTime, hashMemory, hashThreads, 32)
}

func hashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	b := base64.RawStdEncoding
	return hashPrefix + b.EncodeToString(salt) + "$" + b.EncodeToString(argon(password, salt))
}

// noPassword takes the same time as a real hash. Thus the time of an answer does not show if a user exists.
var noPassword = hashPrefix + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)

func passwordIs(stored, password string) bool {
	exists := stored != ""
	if !exists {
		stored = noPassword
	}
	rest, ok := strings.CutPrefix(stored, hashPrefix)
	salt64, want64, ok2 := strings.Cut(rest, "$")
	salt, err := base64.RawStdEncoding.DecodeString(salt64)
	want, err2 := base64.RawStdEncoding.DecodeString(want64)
	if !ok || !ok2 || err != nil || err2 != nil || len(want) != 32 || len(password) > maxPassword {
		return false
	}
	return subtle.ConstantTimeCompare(argon(password, salt), want) == 1 && exists
}

// These parts do not make a password better.
var usualPart = regexp.MustCompile(`password|passwort|bilgewatch|qwert[yz]uiop|asdfghjkl|abcdefgh|letmein|welcome|admin|0?123456789?0?|987654321`)

func checkPassword(name, password string) error {
	rest := strings.ReplaceAll(usualPart.ReplaceAllString(strings.ToLower(password), ""), name, "")
	different := map[rune]bool{}
	for _, c := range rest {
		different[c] = true
	}
	switch {
	case len([]rune(password)) < minPassword:
		return bad("The password needs at least %d characters.", minPassword)
	case len(password) > maxPassword:
		return bad("The password is too long.")
	case len(rest) < 8 || len(different) < 6:
		return bad("This password is too easy to guess.")
	}
	return nil
}

// ---- Limits ----

type attempts struct {
	n     int
	until time.Time
}

// limiter counts the wrong attempts of an address or for a user name. It keeps them only in memory.
type limiter struct {
	mu      sync.Mutex
	m       map[string]attempts
	cleaned time.Time
}

// take counts one attempt before the slow examination, so that parallel attempts cannot go around the limit.
// first is true for the attempt that reaches the limit.
func (l *limiter) take(key string, limit int, window time.Duration) (ok, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := time.Now()
	if l.m == nil {
		l.m = map[string]attempts{}
	}
	if t.Sub(l.cleaned) > time.Minute {
		l.cleaned = t
		for k, x := range l.m {
			if t.After(x.until) {
				delete(l.m, k)
			}
		}
	}
	x := l.m[key]
	if t.After(x.until) {
		x = attempts{until: t.Add(window)}
	}
	if x.n >= limit {
		return false, false
	}
	x.n++
	l.m[key] = x
	return true, x.n == limit
}

func (l *limiter) clear(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.m, k)
	}
}

// giveBack removes an attempt that was correct.
func (l *limiter) giveBack(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if x, ok := l.m[key]; ok && x.n > 0 {
		x.n--
		l.m[key] = x
	}
}

var errTooMany = common.Fail(429, fmt.Sprintf("There were too many wrong attempts. Try again in %d minutes.", tryMinutes))

// clientOf returns the address of the browser, for the limits and the log. The nearest proxy adds the last address of
// the header, and a client cannot change that one. For IPv6, one customer has a full network, so only its first half counts.
func clientOf(r *http.Request) string {
	v := r.Header.Values("X-Forwarded-For")
	s := ""
	if len(v) > 0 {
		s = v[len(v)-1]
		s = strings.TrimSpace(s[strings.LastIndex(s, ",")+1:])
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip, err = netip.ParseAddr(h); err != nil {
			return "unknown"
		}
	}
	if ip = ip.Unmap().WithZone(""); ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// ---- Sessions ----

func hostOf(r *http.Request) string {
	h := strings.ToLower(r.Host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.Trim(h, "[]")
}

func isLocal(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

// sessionCookie has the prefix __Host- on each real host name. A browser then accepts the cookie only with HTTPS and
// only from exactly this host. Some browsers refuse such a cookie on localhost, because there is no HTTPS.
func sessionCookie(r *http.Request, value string, seconds int) *http.Cookie {
	c := &http.Cookie{Name: "__Host-session", Value: value, Path: "/", MaxAge: seconds, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	if isLocal(hostOf(r)) {
		c.Name, c.Secure = "bilgewatch-session", false // Other programs on localhost get and set the same cookies.
	}
	return c
}

// startSession needs the password hash and the second factor that the request had. If a different request changed them or
// the user in the meantime, there is no session.
func (a *App) startSession(w http.ResponseWriter, r *http.Request, id int64, stored, totp string) error {
	token, t := rand.Text()+rand.Text(), common.Now()
	if _, err := a.users.Exec("DELETE FROM sessions WHERE created_at<? OR seen_at<?", t-sessionDays*86400, t-idleHours*3600); err != nil {
		return err
	}
	n, err := affected(a.users.Exec("INSERT INTO sessions SELECT ?,id,?,? FROM users WHERE id=? AND password=? AND totp=?", common.HashOf(token), t, t, id, stored, totp))
	if err != nil {
		return err
	}
	if n == 0 {
		return common.Fail(401, "The password changed in the meantime. Sign in again.")
	}
	if _, err := a.users.Exec("UPDATE users SET last_login=? WHERE id=?", t, id); err != nil {
		return err
	}
	http.SetCookie(w, sessionCookie(r, token, sessionDays*86400))
	return nil
}

// sessionOf returns sql.ErrNoRows if the request has no valid session.
func (a *App) sessionOf(r *http.Request) (*user, error) {
	c, err := r.Cookie(sessionCookie(r, "", 0).Name)
	if err != nil || c.Value == "" {
		return nil, sql.ErrNoRows
	}
	u, t, seen := user{session: common.HashOf(c.Value)}, common.Now(), int64(0)
	if err := a.users.QueryRow(`SELECT u.id,u.name,u.role,u.totp<>'',s.seen_at FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.hash=? AND s.created_at>? AND s.seen_at>?`,
		u.session, t-sessionDays*86400, t-idleHours*3600).Scan(&u.ID, &u.Name, &u.Role, &u.TOTP, &seen); err != nil {
		return nil, err
	}
	// An open page loads the status and new results without a click. This must not keep the session.
	if t-seen > 60 && r.Header.Get("X-Background") == "" {
		// With a full disk this fails, but the pages must still open: they show the problem.
		if _, err := a.users.Exec("UPDATE sessions SET seen_at=? WHERE hash=?", t, u.session); err != nil {
			log.Printf("session: %v", err)
		}
	}
	return &u, nil
}

// login is the only way to the pages and to the API. Without a session, there are only the login page and its files.
func (a *App) login(static fs.FS, next http.Handler) http.Handler {
	files := http.FileServerFS(static)
	open := http.NewServeMux()
	open.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, static, "login.html") })
	// Only full names: with a folder, the path "/fonts/..%2fapp.js" would open the other files too.
	for _, p := range []string{"/login.js", "/style.css", "/icon.svg", "/fonts/archivo.woff2", "/fonts/plex-mono.woff2"} {
		open.Handle("GET "+p, files)
	}
	open.HandleFunc("POST /api/login", handle(a.postLogin))
	open.HandleFunc("POST /api/code", handle(a.postCode))
	open.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		u, err := a.sessionOf(r)
		switch {
		case err == nil:
			to := next
			if a.needsSetup(u) {
				to = setupOnly(u, next)
			}
			to.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
		case !errors.Is(err, sql.ErrNoRows):
			log.Printf("session: %v", err)
			http.Error(w, "internal error, see the container log", http.StatusInternalServerError)
		case r.Method == "GET" && r.URL.Path == "/":
			w.Header().Set("Location", "login") // Relative, because a reverse proxy can use a folder.
			w.WriteHeader(http.StatusSeeOther)
		default:
			handle(func(http.ResponseWriter, *http.Request) (any, error) {
				return nil, common.Fail(401, "Sign in first.")
			})(w, r)
		}
	})
	return open
}

// current returns the user of the session. Only a.login can put one into the request.
func current(r *http.Request) *user {
	if u, ok := r.Context().Value(userKey{}).(*user); ok {
		return u
	}
	return &user{}
}

func (a *App) user(r *http.Request) string { return current(r).Name }

func (a *App) isAdmin(r *http.Request) bool { return current(r).Role == "admin" }

func (a *App) postLogin(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Name, Password, Code string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	name, ip := strings.ToLower(strings.TrimSpace(in.Name)), clientOf(r)
	var id int64
	var stored, totp string
	err := a.users.QueryRow("SELECT id,password,totp FROM users WHERE name=?", name).Scan(&id, &stored, &totp)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Some persons type the password into the wrong field. For this reason, the log never shows an unknown name.
	known := "an unknown user"
	if id > 0 {
		known = name
	}
	if ok, _ := a.tries.take("ip "+ip, triesByIP, tryTime); !ok {
		return nil, errTooMany
	}
	// Also for unknown names: a different answer would show which users exist.
	nameKey := "name " + common.HashOf(name)
	ok, last := a.tries.take(nameKey, triesByName, tryTime)
	if !ok {
		return nil, errTooMany
	}
	done, err := hashTurn(r)
	if err != nil {
		return nil, err
	}
	defer done()
	if !passwordIs(stored, in.Password) {
		log.Printf("audit: refused sign-in of %s from %s", known, ip)
		if last && id > 0 {
			if err := a.audit(byItself, "Sign-in blocked", fmt.Sprintf("%d wrong attempts for %s in %d minutes, the last one from %s", triesByName, name, tryMinutes, ip)); err != nil {
				return nil, err
			}
		}
		return nil, common.Fail(401, "The user name or the password is not correct.")
	}
	a.tries.giveBack("ip " + ip)
	a.tries.giveBack(nameKey)
	if totp != "" {
		if in.Code == "" {
			log.Printf("audit: correct password of %s from %s, the code is missing", name, ip)
			return map[string]bool{"code": true}, nil // The login page now asks for the code.
		}
		if _, err := a.useCode(id, name, "totp", in.Code); err != nil {
			log.Printf("audit: refused second factor of %s from %s", name, ip)
			return nil, err
		}
	}
	return okay, a.enter(w, r, id, name, stored, totp, "Signed in")
}

func (a *App) enter(w http.ResponseWriter, r *http.Request, id int64, name, stored, totp, action string) error {
	if err := a.startSession(w, r, id, stored, totp); err != nil {
		return err
	}
	return a.audit(name, action, "From "+clientOf(r))
}

// postCode sets a password with a one-time code. This is the first sign-in of each user, and also the way back
// after a lost password.
func (a *App) postCode(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Code, Password string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	ip := clientOf(r)
	if ok, _ := a.tries.take("ip "+ip, triesByIP, tryTime); !ok {
		return nil, errTooMany
	}
	code := common.HashOf(strings.ToUpper(strings.TrimSpace(in.Code)))
	var id int64
	var name string
	const valid = " code=? AND code<>'' AND code_until>?"
	err := a.users.QueryRow("SELECT id,name FROM users WHERE"+valid, code, common.Now()).Scan(&id, &name)
	if errors.Is(err, sql.ErrNoRows) {
		log.Printf("audit: refused one-time code from %s", ip)
		return nil, common.Fail(401, "The code is not correct, or it is too old.")
	} else if err != nil {
		return nil, err
	}
	a.tries.giveBack("ip " + ip)
	if err := checkPassword(name, in.Password); err != nil {
		return nil, err
	}
	done, err := hashTurn(r)
	if err != nil {
		return nil, err
	}
	defer done()
	stored := hashPassword(in.Password)
	// The same condition again: two requests with one code must not both succeed.
	n, err := affected(a.users.Exec("UPDATE users SET password=?,code='',code_until=0 WHERE id=? AND"+valid, stored, id, code, common.Now()))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, common.Fail(401, "The code is not correct, or it is too old.")
	}
	if err := a.enter(w, r, id, name, stored, "", "Password set with a one-time code"); err != nil {
		log.Printf("one-time code: %v", err)
		return nil, common.Fail(500, "The new password is active, but the sign-in failed. Sign in with the new password.")
	}
	return okay, nil
}

func affected(r sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func (a *App) postLogout(w http.ResponseWriter, r *http.Request) (any, error) {
	if _, err := a.users.Exec("DELETE FROM sessions WHERE hash=?", current(r).session); err != nil {
		return nil, err
	}
	http.SetCookie(w, sessionCookie(r, "", -1))
	return okay, nil
}

// postPassword changes the password of the user who asks. All other sessions of this user end.
func (a *App) postPassword(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Old, New string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	u := current(r)
	if err := checkPassword(u.Name, in.New); err != nil {
		return nil, err
	}
	done, err := hashTurn(r)
	if err != nil {
		return nil, err
	}
	defer done()
	stored, err := a.checkOwn(r, in.Old)
	if err != nil {
		return nil, err
	}
	// The old hash is a condition: if an admin made a new code in this moment, the reset wins.
	n, err := affected(a.users.Exec("UPDATE users SET password=? WHERE id=? AND password=?", hashPassword(in.New), u.ID, stored))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, common.Fail(409, "The password changed in the meantime. Sign in again.")
	}
	if _, err := a.users.Exec("DELETE FROM sessions WHERE user_id=? AND hash<>?", u.ID, u.session); err != nil {
		return nil, err
	}
	return okay, a.audit(u.Name, "Password changed", "By the user")
}

// ---- User management ----

func (a *App) getUsers(http.ResponseWriter, *http.Request) (any, error) {
	return rows(a.users, `SELECT id,name,role,created_at,created_by,last_login,password<>'' ready,totp<>'' totp,CASE
		WHEN code<>'' THEN code_until ELSE 0 END code_until FROM users ORDER BY name`)
}

// newCode makes a one-time code. The old password, the second factor and all sessions end immediately.
// condition is an additional part of the query.
func newCode(db *sql.DB, id int64, condition string, args ...any) (string, int64, error) {
	tx, err := db.Begin()
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	code, until := rand.Text(), common.Now()+codeHours*3600
	n, err := affected(tx.Exec("UPDATE users SET password='',totp='',totp_new='',code=?,code_until=? WHERE id=?"+condition, append([]any{common.HashOf(code), until, id}, args...)...))
	if err != nil {
		return "", 0, err
	}
	if n == 0 {
		return "", 0, sql.ErrNoRows
	}
	if _, err := tx.Exec("DELETE FROM sessions WHERE user_id=?", id); err != nil {
		return "", 0, err
	}
	return code, until, tx.Commit()
}

func (a *App) postUser(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Name, Role string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(in.Name))
	if !userName.MatchString(name) {
		return nil, bad("A user name can have letters from a to z, digits and the characters . _ @ -")
	}
	if in.Role != "admin" && in.Role != "reader" {
		return nil, bad("invalid role")
	}
	var id int64
	err := a.users.QueryRow(`INSERT INTO users(name,role,created_at,created_by) VALUES(?,?,?,?) ON CONFLICT DO NOTHING
		RETURNING id`, name, in.Role, common.Now(), a.user(r)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, bad("This user exists already.")
	} else if err != nil {
		return nil, err
	}
	note(r, "%s, role %s", name, in.Role)
	code, until, err := newCode(a.users, id, "")
	return map[string]any{"name": name, "code": code, "until": until}, err
}

// Two admins can change each other at the same time. This condition makes sure that one admin always stays: the session
// must still exist in the moment of the change.
const byAdmin = " AND EXISTS(SELECT 1 FROM sessions s JOIN users a ON a.id=s.user_id WHERE s.hash=? AND a.role='admin')"

var errNoAdmin = common.Fail(403, "You are not an admin now.")

// otherUser returns the user of the address. An admin cannot use it for the own account.
func (a *App) otherUser(r *http.Request) (id int64, name, role string, err error) {
	if id, err = pathID(r); err != nil {
		return
	}
	if err = a.users.QueryRow("SELECT name,role FROM users WHERE id=?", id).Scan(&name, &role); err == nil && id == current(r).ID {
		err = bad("You cannot do this with your own account.")
	}
	return
}

func (a *App) patchUser(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Role string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	id, name, old, err := a.otherUser(r)
	if err != nil {
		return nil, err
	}
	if in.Role != "admin" && in.Role != "reader" {
		return nil, bad("invalid role")
	}
	if in.Role == old {
		return okay, nil
	}
	if n, err := affected(a.users.Exec("UPDATE users SET role=? WHERE id=?"+byAdmin, in.Role, id, current(r).session)); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, errNoAdmin
	}
	note(r, "%s: %s → %s", name, old, in.Role)
	return okay, nil
}

func (a *App) postUserCode(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, name, _, err := a.otherUser(r)
	if err != nil {
		return nil, err
	}
	code, until, err := newCode(a.users, id, byAdmin, current(r).session)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoAdmin
	} else if err != nil {
		return nil, err
	}
	a.tries.clear(codeKeys("totp", id)...)
	a.tries.clear(codeKeys("totp_new", id)...)
	note(r, "%s", name)
	return map[string]any{"name": name, "code": code, "until": until}, nil
}

func (a *App) deleteUser(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, name, _, err := a.otherUser(r)
	if err != nil {
		return nil, err
	}
	if n, err := affected(a.users.Exec("DELETE FROM users WHERE id=?"+byAdmin, id, current(r).session)); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, errNoAdmin
	}
	note(r, "%s", name)
	return okay, nil
}

// AdminCommand runs on the server with "docker compose exec". It makes the first admin, and it opens an account again
// if nobody can sign in. There is no page for the first setup, so a stranger cannot be faster than the owner.
func AdminCommand(cfg Config, args []string, out io.Writer) error {
	if len(args) != 1 || !userName.MatchString(strings.ToLower(args[0])) {
		return errors.New("use: bilgewatch admin <name>. A name can have letters from a to z, digits and the characters . _ @ -")
	}
	name, dbPath := strings.ToLower(args[0]), filepath.Join(cfg.DataDir, "bilgewatch.db")
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("start Bilgewatch one time before you make an admin: %w", err)
	}
	db, err := openDB(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	users, err := openUsers(cfg.DataDir)
	if err != nil {
		return err
	}
	defer users.Close()
	var id int64
	if err := users.QueryRow(`INSERT INTO users(name,role,created_at,created_by) VALUES(?,'admin',?,?) ON CONFLICT(name) DO UPDATE
		SET role='admin' RETURNING id`, name, common.Now(), byCommand).Scan(&id); err != nil {
		return err
	}
	code, until, err := newCode(users, id, "")
	if err != nil {
		return err
	}
	if err := (&App{db: db}).audit(byCommand, "One-time code for an admin made", name); err != nil {
		return err
	}
	where := "http://127.0.0.1:" + Env("PORT", "8088")
	if len(cfg.AllowedHosts) > 0 && cfg.AllowedHosts[0] != "*" {
		where = "https://" + cfg.AllowedHosts[0]
	}
	fmt.Fprintf(out, "Open this page and set a password for the admin %q. The link is valid one time, until %s.\n\n%s/login#code=%s/%s\n\nAn earlier password and the second factor of this user are not valid now.\n",
		name, time.Unix(until, 0).Format("2006-01-02 15:04"), where, code, name)
	return nil
}

// warnWithoutAdmin tells the owner in the container log how to make the first admin.
func (a *App) warnWithoutAdmin() {
	var n int
	if a.users.QueryRow("SELECT COUNT(*) FROM users WHERE role='admin' AND password<>''").Scan(&n) == nil && n == 0 {
		log.Print("no admin can sign in. To make one: docker compose exec bilgewatch bilgewatch admin <name>")
	}
}
