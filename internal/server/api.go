package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"bilgewatch/internal/common"
)

func bad(f string, a ...any) error { return common.Fail(400, fmt.Sprintf(f, a...)) }

func handle(f handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := f(w, r)
		var he common.HTTPError
		switch {
		case err == nil && v == nil:
			return
		case errors.As(err, &he):
		case errors.Is(err, sql.ErrNoRows):
			he = common.Fail(404, "not found")
		case err != nil:
			log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
			he = common.Fail(500, "internal error, see the container log")
		}
		w.Header().Set("Content-Type", "application/json")
		if he.Code != 0 {
			w.WriteHeader(he.Code)
			v = map[string]string{"error": he.Msg}
		}
		json.NewEncoder(w).Encode(v)
	}
}

func (a *App) routes(static fs.FS) http.Handler {
	api := http.NewServeMux()
	// Each route that writes must use a.change: it examines the role and fills the audit log.
	api.HandleFunc("GET /api/status", handle(a.getStatus))
	api.HandleFunc("GET /api/summary", handle(a.getSummary))
	api.HandleFunc("GET /api/search", handle(a.getSearch))
	api.HandleFunc("GET /api/issues", handle(a.getIssues))
	api.HandleFunc("GET /api/cis", handle(a.getCIS))
	api.HandleFunc("GET /api/actions", handle(a.getActions))
	api.HandleFunc("GET /api/compare", handle(a.getCompare))
	api.HandleFunc("GET /api/graph", handle(a.getGraph))
	api.HandleFunc("GET /api/graph/{id}", handle(a.getGraphTarget))
	api.HandleFunc("POST /api/upgrades", a.change("Newer versions scanned", a.postUpgrades))
	api.HandleFunc("GET /api/backups", handle(a.getBackups))
	api.HandleFunc("POST /api/backups", a.change("Backup made", a.postBackup))
	// This asks a registry that the user names, with a saved login.
	api.HandleFunc("GET /api/tags", a.adminOnly(a.getTags))
	api.HandleFunc("GET /api/registries", handle(a.getRegistries))
	api.HandleFunc("POST /api/registries", a.change("Registry login saved", a.addRegistry))
	api.HandleFunc("DELETE /api/registries/{host}", a.change("Registry login deleted", a.deleteRegistry))
	api.HandleFunc("GET /api/targets", handle(a.getTargets))
	api.HandleFunc("GET /api/trends", handle(a.getTrends))
	api.HandleFunc("POST /api/targets", a.change("Registry image added", a.addTarget))
	api.HandleFunc("GET /api/targets/{id}", handle(a.getTarget))
	api.HandleFunc("PATCH /api/targets/{id}", a.change("Target changed", a.patchTarget))
	api.HandleFunc("DELETE /api/targets/{id}", a.change("Target deleted", a.deleteTarget))
	api.HandleFunc("GET /api/targets/{id}/sbom", handle(a.getSBOM))
	api.HandleFunc("GET /api/findings", handle(a.getFindings))
	api.HandleFunc("GET /api/findings.csv", handle(a.getCSV))
	api.HandleFunc("GET /api/rules/{id}", handle(a.getRule))
	api.HandleFunc("GET /api/packages", handle(a.getPackages))
	api.HandleFunc("GET /api/scans", handle(a.getScans))
	api.HandleFunc("POST /api/scans", a.change("Scan started", a.postScan))
	api.HandleFunc("DELETE /api/scans/{id}", a.change("Scan canceled", a.cancelScan))
	api.HandleFunc("GET /api/ignores", handle(a.getIgnores))
	api.HandleFunc("GET /api/ignores/preview", handle(a.previewIgnore))
	api.HandleFunc("POST /api/ignores", a.change("Exception added", a.addIgnore))
	api.HandleFunc("DELETE /api/ignores/{id}", a.change("Exception removed", a.deleteIgnore))
	api.HandleFunc("GET /api/exclusions", handle(a.getExclusions))
	api.HandleFunc("GET /api/hosts", handle(a.getHosts))
	api.HandleFunc("GET /api/updates", handle(a.getUpdates))
	api.HandleFunc("POST /api/hosts/codes", a.change("Code for a new host made", a.postHostCode))
	api.HandleFunc("PATCH /api/hosts/{id}", a.change("Host changed", a.patchHost))
	api.HandleFunc("PUT /api/hosts/{id}/rating", a.change("Host rated", a.putRating))
	api.HandleFunc("PUT /api/hosts/{id}/labels", a.change("Group and tags of a host changed", a.putLabels))
	api.HandleFunc("POST /api/groups", a.change("Group added", a.postGroup))
	api.HandleFunc("PATCH /api/groups/{id}", a.change("Group changed", a.patchGroup))
	api.HandleFunc("DELETE /api/groups/{id}", a.change("Group deleted", a.deleteGroup))
	api.HandleFunc("DELETE /api/hosts/{id}", a.change("Host deleted", a.deleteHost))
	api.HandleFunc("GET /api/tools", handle(a.getTools))
	api.HandleFunc("GET /api/audit", a.adminOnly(a.getAudit)) // It has the names and addresses of all users.
	api.HandleFunc("GET /api/settings", handle(a.getSettings))
	api.HandleFunc("PUT /api/settings", a.change("Settings changed", a.putSettings))
	api.HandleFunc("GET /api/users", a.adminOnly(a.getUsers))
	api.HandleFunc("POST /api/users", a.change("User added", a.postUser))
	api.HandleFunc("PATCH /api/users/{id}", a.change("Role changed", a.patchUser))
	api.HandleFunc("POST /api/users/{id}/code", a.change("Password reset", a.postUserCode))
	api.HandleFunc("DELETE /api/users/{id}", a.change("User deleted", a.deleteUser))
	// Each user can use these, but only for the own session and the own account.
	api.HandleFunc("POST /api/logout", handle(a.postLogout))
	api.HandleFunc("POST /api/password", handle(a.postPassword))
	api.HandleFunc("POST /api/totp", handle(a.postTOTP))
	api.HandleFunc("POST /api/totp/confirm", handle(a.postTOTPConfirm))
	api.HandleFunc("POST /api/totp/off", handle(a.postTOTPOff))
	api.Handle("GET /", http.FileServerFS(static))

	csrf := http.NewCrossOriginProtection()
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		// Only the health check in the container uses this address.
		if ip, err := netip.ParseAddrPort(r.RemoteAddr); err != nil || !ip.Addr().Unmap().IsLoopback() {
			http.NotFound(w, r)
			return
		}
		if err := a.db.Ping(); err != nil {
			http.Error(w, "database", 503)
			return
		}
		io.WriteString(w, "ok")
	})
	root.Handle("/", a.hostCheck(csrf.Handler(a.login(static, api))))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/fonts/") { // A new font gets a new name.
			h.Set("Cache-Control", "max-age=31536000, immutable")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		if h.Get("Cache-Control") == "" {
			h.Set("Cache-Control", "no-cache")
		}
		// Read all of the request first. If not, a slow request could wait here with a session that ends in the meantime.
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			http.Error(w, "The request is too large or not complete.", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		root.ServeHTTP(w, r)
	})
}

// hostCheck stops DNS rebinding, and it refuses requests that a different web page starts.
func (a *App) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// With ALLOWED_HOSTS, a proxy that does not send the correct host name must not work without a message.
		if h := hostOf(r); !(isLocal(h) && len(a.cfg.AllowedHosts) == 0) && !slices.Contains(a.cfg.AllowedHosts, h) && !slices.Contains(a.cfg.AllowedHosts, "*") {
			http.Error(w, "The host name "+strconv.Quote(h)+" is not permitted. Add it to ALLOWED_HOSTS in the .env file.", http.StatusMisdirectedRequest)
			return
		}
		// Some GET requests start work, for example at a registry. Only this page can start them.
		if s := r.Header.Get("Sec-Fetch-Site"); strings.HasPrefix(r.URL.Path, "/api/") && s != "" && s != "same-origin" && s != "none" {
			http.Error(w, "A request from a different site is not permitted.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, bad("invalid id")
	}
	return id, nil
}

func body(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return bad("invalid request: %v", err)
	}
	return nil
}

var okay = map[string]bool{"ok": true}
