package server

import (
	"bytes"
	"cmp"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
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
	api.HandleFunc("POST /api/ignores", a.change("Exception added", a.addIgnore))
	api.HandleFunc("DELETE /api/ignores/{id}", a.change("Exception removed", a.deleteIgnore))
	api.HandleFunc("GET /api/exclusions", handle(a.getExclusions))
	api.HandleFunc("GET /api/hosts", handle(a.getHosts))
	api.HandleFunc("GET /api/updates", handle(a.getUpdates))
	api.HandleFunc("POST /api/hosts/codes", a.change("Code for a new host made", a.postHostCode))
	api.HandleFunc("PATCH /api/hosts/{id}", a.change("Host changed", a.patchHost))
	api.HandleFunc("PUT /api/hosts/{id}/rating", a.change("Host rated", a.putRating))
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

// ---- Status and dashboard ----

func (a *App) getStatus(_ http.ResponseWriter, r *http.Request) (any, error) {
	queue, err := row(a.db, "SELECT COUNT(CASE WHEN status='queued' THEN 1 END) queued,COALESCE(MAX(finished_at),0) last_finished FROM scans")
	if err != nil {
		return nil, err
	}
	cur, err := rows(a.db, "SELECT s.id,s.target_id,t.name,t.kind,t.host_id,s.started_at FROM scans s JOIN targets t ON t.id=s.target_id WHERE s.status='running'")
	if err != nil {
		return nil, err
	}
	var reading int
	a.mu.Lock()
	queue["docker_error"] = a.dockerErr
	a.mu.Unlock()
	// The local agent reads each new image one time before its first scan.
	if err := a.db.QueryRow("SELECT COUNT(*) FROM targets t WHERE t.host_id=0 AND t.present=1 AND t.enabled=1 AND t.kind IN('image','dir') AND t.sbom_id<>t.image_id AND t.last_error=''" + scopeSQL(a.setting("scan_scope"))).Scan(&reading); err != nil {
		return nil, err
	}
	queue["reading"] = reading
	queue["running"] = cur
	queue["user"] = a.user(r)
	queue["admin"] = a.isAdmin(r)
	queue["totp"] = current(r).TOTP
	if queue["hosts"], err = rows(a.db, "SELECT id,name FROM hosts WHERE accepted_at>0 ORDER BY name"); err != nil {
		return nil, err
	}
	queue["label"] = a.cfg.HostLabel
	queue["version"] = Version
	queue["feeds"] = a.cfg.Feeds
	queue["feeds_error"] = a.setting("feeds_error")
	if n := a.nextFullRun(); !n.IsZero() {
		queue["next_run"] = n.Unix()
	}
	if t := a.trivyData(); t > 0 {
		queue["db_updated"] = t
	}
	updated, _ := queue["db_updated"].(int64)
	if queue["problems"], err = a.problems(updated); err != nil {
		return nil, err
	}
	if !a.isAdmin(r) { // Only an admin can open the audit log.
		queue["problems"] = slices.DeleteFunc(queue["problems"].([]problem), func(p problem) bool { return p.Link == "#/audit" })
	}
	queue["counts"], err = a.menuCounts(r.URL.Query())
	return queue, err
}

// menuCounts returns the numbers of the menu. Each one agrees with the list that its entry opens. The updates are only
// the ones that a usual upgrade installs.
func (a *App) menuCounts(q url.Values) (map[string]any, error) {
	c, err := row(a.db, `SELECT (SELECT COUNT(DISTINCT f.rule)`+fromOpen+open+viewSQL(q)+`) findings,(SELECT COUNT(*) FROM targets t WHERE t.present=1 AND t.enabled=1`+viewSQL(q)+`) inventory,
		(SELECT COUNT(*) FROM hosts WHERE state='active')+1 hosts,(SELECT COUNT(*) FROM ignores i LEFT JOIN targets t ON t.id=i.target_id WHERE t.id IS NULL OR 1=1`+hostSQL(q)+`) exceptions`)
	if err != nil {
		return nil, err
	}
	hs, err := rows(a.db, "SELECT id FROM (SELECT 0 id UNION ALL SELECT id FROM hosts WHERE state='active') t WHERE 1=1"+strings.ReplaceAll(hostSQL(q), "t.host_id", "t.id"))
	n := 0
	for _, h := range hs {
		if l := a.readUpdates(h["id"].(int64)).List; l != nil {
			for _, u := range l.Items {
				if !u.Held {
					n++
				}
			}
		}
	}
	c["updates"] = n
	if err != nil {
		return nil, err
	}
	list, err := a.issues(viewSQL(q))
	c["issues"] = len(list)
	return c, err
}

const (
	// urgent: known attacks, or high severity with a high probability of an attack. A distribution sometimes gives a
	// medium severity to a problem with a very high general score. It is urgent too, because attacks are probable.
	// A sign of an attack is urgent if its severity is high.
	// Without a result of the check, "no signs of an attack" is not true.
	unchecked = "(t.kind<>'candidate' AND (t.kind<>'container' OR t.running>0) AND (','||t.sources||',' NOT LIKE '%,compromise,%' OR t.kind='host' AND ','||t.sources||',' NOT LIKE '%,system,%'))"
	urgent    = "(f.class='compromise' AND f.sev>=3 OR f.class='vuln' AND (r.kev=1 OR ((f.sev>=3 OR f.sev=2 AND r.cvss>=9) AND r.epss>=0.1)))"
	// noSource: the distribution has a fix, but the host cannot get it with an update. See limitFixes.
	// upstream: only the maker of the image can use the fixed version of a program or library.
	upstream = "(f.class='vuln' AND f.fixed<>'' AND f.location<>'' AND t.kind<>'dir')"
	noSource = "(f.status LIKE 'fixed in %')"
	isNew    = "(f.baseline=0 AND f.first_seen>=unixepoch()-7*86400)"
	fromOpen = " FROM findings f JOIN targets t ON t.id=f.target_id JOIN rules r ON r.id=f.rule WHERE t.present=1 AND t.enabled=1 "
	open     = " AND f.resolved_at=0 AND f.ignore_id=0 "
	sevCount = "COUNT(CASE WHEN f.sev=4 THEN 1 END) critical,COUNT(CASE WHEN f.sev=3 THEN 1 END) high,COUNT(CASE WHEN f.sev=2 THEN 1 END) medium,COUNT(CASE WHEN f.sev=1 THEN 1 END) low,COUNT(CASE WHEN f.sev=0 THEN 1 END) unknown"
)

func (a *App) getSummary(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	scope, scopeName := viewSQL(q), "all"
	if q.Get("scope") == "in_use" {
		scopeName = "in_use"
	}
	if hostSQL(q) != "" {
		scopeName += "@" + q.Get("host")
	}
	out := map[string]any{}
	var err error
	one := func(k, q string, args ...any) {
		if err == nil {
			out[k], err = row(a.db, q, args...)
		}
	}
	many := func(k, q string, args ...any) {
		if err == nil {
			out[k], err = rows(a.db, q, args...)
		}
	}
	one("counts", "SELECT "+sevCount+",COUNT(*) total,COUNT(DISTINCT f.rule) rules,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable,COUNT(CASE WHEN f.fixed<>'' AND f.sev>=3 THEN 1 END) fixable_high,"+
		"COUNT(CASE WHEN f.fixed='' AND f.class='vuln' THEN 1 END) nofix,COUNT(CASE WHEN f.class='compromise' THEN 1 END) compromise,COUNT(CASE WHEN f.class='container' THEN 1 END) container,"+
		"COUNT(DISTINCT CASE WHEN "+urgent+" THEN f.rule END) urgent,COUNT(DISTINCT CASE WHEN r.kev=1 THEN f.rule END) kev,"+
		"COUNT(CASE WHEN f.class='secret' THEN 1 END) secrets,COUNT(CASE WHEN f.class='misconfig' THEN 1 END) misconfigs,"+
		"COUNT(CASE WHEN f.class='vuln' THEN 1 END) vulns,COUNT(CASE WHEN "+isNew+" THEN 1 END) new,COUNT(CASE WHEN "+isNew+" AND f.sev>=3 THEN 1 END) new_high"+fromOpen+open+scope)
	many("split", "SELECT CASE WHEN f.fixed='' AND f.class='vuln' THEN 'no' WHEN "+upstream+" THEN 'upstream' ELSE 'can' END fix,"+sevCount+fromOpen+open+scope+" GROUP BY 1 ORDER BY 1")
	one("resolved", "SELECT COUNT(*) n"+fromOpen+"AND f.resolved_at>=unixepoch()-7*86400"+scope)
	one("targets", "SELECT COUNT(*) total,COUNT(CASE WHEN last_scan_at>0 THEN 1 END) scanned,COUNT(CASE WHEN "+eolPast+" THEN 1 END) eol,COUNT(CASE WHEN "+eolSoon+" THEN 1 END) eol_soon,COUNT(CASE WHEN t.update_state='available' THEN 1 END) updates,COUNT(CASE WHEN "+abandoned+" THEN 1 END) abandoned,COUNT(CASE WHEN t.wanted_image<>'' THEN 1 END) stale,COUNT(CASE WHEN t.exposed=1 AND t.kind='container' THEN 1 END) exposed,COUNT(CASE WHEN last_error<>'' THEN 1 END) failed,COUNT(CASE WHEN "+unchecked+" THEN 1 END) unchecked,COUNT(CASE WHEN running>0 THEN 1 END) running FROM targets t WHERE present=1 AND enabled=1"+scope)
	many("fix_first", "SELECT f.rule,f.class,MAX(f.sev) sev,MAX(r.title) title,MAX(r.kev) kev,MAX(r.epss) epss,COUNT(DISTINCT f.target_id) targets,COUNT(DISTINCT CASE WHEN t.in_use=1 THEN f.target_id END) in_use,MAX((f.fixed<>'')*(1+(f.location='' OR t.kind='dir'))) fixable,COUNT(DISTINCT CASE WHEN f.fixed<>'' AND (f.location='' OR t.kind='dir') THEN f.target_id END) fix_targets,MAX("+noSource+") no_source,MAX(t.exposed) exposed,NOT MAX("+remote+") local,MAX("+newlyUrgent+") newly,GROUP_CONCAT(DISTINCT f.pkg) pkgs"+
		fromOpen+open+scope+" AND "+urgent+" GROUP BY f.rule ORDER BY f.class='compromise' DESC,local,kev DESC,exposed DESC,in_use>0 DESC,fixable DESC,epss DESC LIMIT 8")
	many("top_targets", "SELECT t.id,t.name,t.host_id,t.kind,t.in_use,t.running,t.exposed,"+eolPast+" eol,"+sevCount+fromOpen+open+scope+" GROUP BY t.id ORDER BY critical DESC,high DESC LIMIT 8")
	many("trend", "SELECT * FROM (SELECT day,critical,high,medium,low,fixable FROM snapshots WHERE scope=? ORDER BY day DESC LIMIT 90) ORDER BY day", scopeName)
	one("unused", "SELECT COUNT(*) n,(SELECT COUNT(*)"+fromOpen+open+"AND t.in_use=0"+hostSQL(q)+") findings FROM targets t WHERE present=1 AND enabled=1 AND in_use=0"+hostSQL(q))
	if err == nil {
		out["fix_times"], err = a.fixTimes(scope)
	}
	return out, err
}

// ---- Targets ----

func (a *App) getTargets(_ http.ResponseWriter, r *http.Request) (any, error) {
	ts, err := rows(a.db, `SELECT t.id,t.kind,t.name,t.image_id,t.size,t.created,t.containers,t.running,t.in_use,t.enabled,t.os,`+eolPast+` eol,`+notice+` notice,`+stuck+` stuck,t.exposed,t.image_name,t.origin,t.update_state,t.warning,t.last_scan_at,t.last_error,t.pkg_count,t.project,t.service,t.workdir,t.wanted_image,t.host_id,COALESCE(u.n,0) urgent,COALESCE(re.port,0) port,COALESCE(re.choice,'') choice,
		COALESCE(c.critical,0) critical,COALESCE(c.high,0) high,COALESCE(c.medium,0) medium,COALESCE(c.low,0) low,COALESCE(c.unknown,0) unknown,COALESCE(c.fixable,0) fixable,COALESCE(c.new,0) new,
		(SELECT s.status FROM scans s WHERE s.target_id=t.id AND s.status IN('queued','running') LIMIT 1) scan_status
		FROM targets t LEFT JOIN (SELECT f.target_id,`+sevCount+`,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable,COUNT(CASE WHEN `+isNew+` THEN 1 END) new FROM findings f WHERE 1=1`+open+`GROUP BY f.target_id) c ON c.target_id=t.id
		LEFT JOIN (SELECT f.target_id,COUNT(DISTINCT f.rule) n FROM findings f JOIN rules r ON r.id=f.rule WHERE `+urgent+open+`GROUP BY 1) u ON u.target_id=t.id LEFT JOIN reach re ON re.target_id=t.id
		WHERE t.present=1`+hostSQL(r.URL.Query())+` ORDER BY critical DESC,high DESC,t.name`)
	for _, t := range ts {
		t["containers"] = json.RawMessage(t["containers"].(string))
	}
	return ts, err
}

func (a *App) getTarget(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	t, err := row(a.db, "SELECT * FROM targets WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	diff := t["diff_ids"].(string)
	delete(t, "diff_ids")
	t["containers"] = json.RawMessage(t["containers"].(string))
	more, err := row(a.db, "SELECT "+notice+" notice,"+stuck+" stuck FROM targets t WHERE t.id=?", id)
	if err != nil {
		return nil, err
	}
	t["notice"], t["stuck"] = more["notice"], more["stuck"]
	products, err := rows(a.db, "SELECT p.name,p.version,l.eol,l.latest,l.eol<>'' AND l.eol<=date('now') past,l.eol<>'' AND l.eol<=date('now','+180 days') soon FROM target_products p JOIN lifecycles l ON l.product=p.product AND l.cycle=p.cycle WHERE p.target_id=? ORDER BY l.eol='',l.eol", id)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"target": t, "products": products}
	if out["reach"], err = a.containersOf("t.id=?", id); err != nil {
		return nil, err
	}
	if out["counts"], err = row(a.db, "SELECT "+sevCount+`,COUNT(*) total,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable,COUNT(CASE WHEN f.class='vuln' THEN 1 END) vulns,COUNT(CASE WHEN f.class='compromise' THEN 1 END) compromise,COUNT(CASE WHEN f.class='container' THEN 1 END) container,
		COUNT(CASE WHEN f.class='secret' THEN 1 END) secrets,COUNT(CASE WHEN f.class='misconfig' THEN 1 END) misconfigs,COUNT(CASE WHEN `+isNew+` THEN 1 END) new,COUNT(DISTINCT CASE WHEN f.class='vuln' AND `+urgent+` THEN f.rule END) urgent
		FROM findings f JOIN rules r ON r.id=f.rule WHERE f.target_id=?`+open, id); err != nil {
		return nil, err
	}
	layers, err := rows(a.db, `SELECT l.idx,l.diff_id,l.size,l.command,l.created,(SELECT COUNT(*) FROM packages p WHERE p.target_id=l.target_id AND p.layer=l.diff_id) packages,
		COALESCE(c.critical,0) critical,COALESCE(c.high,0) high,COALESCE(c.medium,0) medium,COALESCE(c.low,0) low,COALESCE(c.unknown,0) unknown,COALESCE(c.total,0) total
		FROM layers l LEFT JOIN (SELECT f.layer,`+sevCount+`,COUNT(*) total FROM findings f WHERE f.target_id=?1`+open+`GROUP BY f.layer) c ON c.layer=l.diff_id WHERE l.target_id=?1 ORDER BY l.idx`, id)
	if err != nil {
		return nil, err
	}
	out["layers"] = layers
	if out["upgrades"], err = a.upgradeList("", id); err != nil {
		return nil, err
	}
	// Another image of the same host is a base image if its layers are the start of this image.
	// The longest match is the nearest base image.
	if diff != "" {
		base, err := rows(a.db, `SELECT id,name,length(diff_ids)-length(replace(diff_ids,',',''))+1 layers,`+notice+` notice FROM targets t WHERE id<>? AND host_id=? AND present=1 AND diff_ids<>'' AND substr(?,1,length(diff_ids)+1)=diff_ids||',' ORDER BY length(diff_ids) DESC,name LIMIT 1`, id, t["host_id"], diff)
		if err != nil {
			return nil, err
		}
		if len(base) > 0 {
			out["base"] = base[0]
		}
		if out["derived"], err = rows(a.db, `SELECT id,name FROM targets WHERE id<>? AND host_id=? AND present=1 AND substr(diff_ids,1,?)=? ORDER BY name LIMIT 50`, id, t["host_id"], len(diff)+1, diff+","); err != nil {
			return nil, err
		}
	}
	if out["ecosystems"], err = rows(a.db, "SELECT eco,COUNT(*) n FROM packages WHERE target_id=? GROUP BY eco ORDER BY n DESC", id); err != nil {
		return nil, err
	}
	// Connect a container with its image, and an image with its containers.
	if out["related"], err = rows(a.db, "SELECT id,kind,name,(SELECT COUNT(*) FROM findings f WHERE f.target_id=t.id"+open+") findings,(SELECT COUNT(*) FROM findings f WHERE f.target_id=t.id AND f.sev=4"+open+") critical FROM targets t WHERE present=1 AND host_id=?4 AND ((?1='container' AND kind='image' AND name IN(?2,?2||':latest')) OR (?1='image' AND kind='container' AND (image_name=?3 OR image_name||':latest'=?3))) ORDER BY name",
		t["kind"], t["image_name"], t["name"], t["host_id"]); err != nil {
		return nil, err
	}
	out["scans"], err = rows(a.db, "SELECT * FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 30", id)
	_, statErr := os.Stat(a.reportPath(id))
	out["has_report"] = statErr == nil
	return out, err
}

var imageRef = regexp.MustCompile(`^[a-z0-9][A-Za-z0-9._:/@-]{0,300}$`)

func (a *App) addTarget(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Ref string `json:"ref"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	ref := strings.TrimSpace(in.Ref)
	if !imageRef.MatchString(ref) {
		return nil, bad("This is not a valid image reference. Example: ghcr.io/org/app:1.2")
	}
	ref = docker.WithTag(ref)
	t := common.Now()
	var id int64
	if err := a.db.QueryRow(`INSERT INTO targets(kind,name,in_use,first_seen,last_seen) VALUES('registry',?,1,?,?) ON CONFLICT(host_id,kind,name) DO UPDATE SET last_seen=excluded.last_seen RETURNING id`, ref, t, t).Scan(&id); err != nil {
		return nil, err
	}
	note(r, "%s", ref)
	return map[string]any{"id": id}, a.queueOne(id, "manual", a.user(r))
}

func (a *App) patchTarget(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Enabled bool   `json:"enabled"`
		Reason  string `json:"reason"`
		Days    int64  `json:"days"`

		Reach *string `json:"reach"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	name, err := a.targetName(id)
	if err != nil {
		return nil, err
	}
	if in.Reach != nil {
		if err := a.setReach(id, *in.Reach); err != nil {
			return nil, err
		}
		note(r, "%s: access from the network is %s", name, cmp.Or(*in.Reach, "not decided"))
		return okay, nil
	}
	if in.Enabled {
		if _, err := a.db.Exec("UPDATE targets SET enabled=1,"+noExclusion+" WHERE id=?", id); err != nil {
			return nil, err
		}
		note(r, "%s: included again", name)
	} else {
		until, err := endDate(&in.Reason, in.Days)
		if err != nil {
			return nil, err
		}
		if _, err := a.db.Exec("UPDATE targets SET enabled=0,excluded_reason=?,excluded_by=?,excluded_at=?,excluded_until=? WHERE id=?", in.Reason, a.user(r), common.Now(), until, id); err != nil {
			return nil, err
		}
		note(r, "%s: excluded %s. Reason: %s", name, untilText(until), in.Reason)
		if _, err := a.db.Exec("UPDATE scans SET status='canceled',finished_at=?,error='The target is excluded.' WHERE target_id=? AND status='queued'", common.Now(), id); err != nil {
			return nil, err
		}
	}
	return okay, a.snapshot()
}

func (a *App) deleteTarget(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	name, err := a.targetName(id)
	if err != nil {
		return nil, err
	}
	res, err := a.db.Exec("DELETE FROM targets WHERE id=? AND kind='registry'", id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, bad("Only registry targets can be deleted. Exclude the target instead.")
	}
	note(r, "%s", name)
	os.Remove(a.reportPath(id))
	return okay, a.snapshot()
}

// ---- Findings ----

func filter(q url.Values) (string, []any, error) {
	w, args := "", []any{}
	switch s := q.Get("state"); s {
	case "", "open":
		w += open
	case "new":
		w += open + "AND " + isNew
	case "resolved":
		w += " AND f.resolved_at>0"
	case "urgent":
		w += open + "AND " + newlyUrgent
	case "ignored":
		w += " AND f.resolved_at=0 AND f.ignore_id<>0"
	default:
		return "", nil, bad("invalid state")
	}
	w += viewSQL(q)
	if s := q.Get("sev"); s != "" {
		var ns []string
		for _, x := range strings.Split(s, ",") {
			n, err := strconv.Atoi(x)
			if err != nil || n < 0 || n > 4 {
				return "", nil, bad("invalid severity")
			}
			ns = append(ns, strconv.Itoa(n))
		}
		w += " AND f.sev IN(" + strings.Join(ns, ",") + ")"
	}
	if s := q.Get("class"); s != "" {
		w += " AND f.class=?"
		args = append(args, s)
	}
	if s := q.Get("target"); s != "" {
		w += " AND f.target_id=?"
		args = append(args, s)
	}
	if s := q.Get("layer"); s != "" {
		w += " AND f.layer=?"
		args = append(args, s)
	}
	switch q.Get("fix") {
	case "yes":
		w += " AND f.fixed<>''"
	case "no":
		w += " AND f.fixed='' AND f.class='vuln'"
	case "no_source":
		w += " AND " + noSource
	case "can":
		w += " AND NOT(f.fixed='' AND f.class='vuln') AND NOT " + upstream
	case "upstream":
		w += " AND " + upstream
	}
	if s := q.Get("pkg"); s != "" {
		w += " AND f.pkg=?"
		args = append(args, s)
	}
	if s := q.Get("eco"); s != "" {
		w += " AND f.eco=?"
		args = append(args, s)
	}
	if s := q.Get("rule"); s != "" {
		w += " AND f.rule=?"
		args = append(args, s)
	}
	if q.Get("exposed") == "1" {
		w += " AND t.exposed=1"
	}
	if q.Get("kev") == "1" {
		w += " AND r.kev=1"
	}
	switch q.Get("from") {
	case "local":
		w += " AND f.class='vuln' AND NOT " + remote
	case "network":
		w += " AND f.class='vuln' AND " + remote
	}
	if q.Get("urgent") == "1" {
		w += " AND " + urgent
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		l := likeArg(s)
		w += ` AND (f.rule LIKE ? ESCAPE '\' OR f.pkg LIKE ? ESCAPE '\' OR r.title LIKE ? ESCAPE '\' OR f.location LIKE ? ESCAPE '\')`
		args = append(args, l, l, l, l)
	}
	return w, args, nil
}

const pageSize = 50

// orderBy makes the sort order for a click on a table header. Only known columns pass.
func orderBy(q url.Values, cols map[string]string, def string) (string, error) {
	key := q.Get("sort")
	if key == "" {
		return def, nil
	}
	col, ok := cols[key]
	if !ok {
		return "", bad("invalid sort")
	}
	// Rows without a value are always last.
	empty := "COALESCE(" + strings.TrimSuffix(col, " COLLATE NATCMP") + ",'')='',"
	if q.Get("dir") == "desc" {
		col += " DESC"
	}
	return empty + col + "," + def, nil
}

// fromFor selects the targets. The page of one target also works for excluded targets and candidates.
func fromFor(q url.Values) string {
	if q.Get("target") == "" {
		return fromOpen
	}
	return strings.Replace(fromOpen, "t.present=1 AND t.enabled=1", "(t.present=1 OR t.kind='candidate')", 1)
}

func (a *App) getFindings(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	w, args, err := filter(q)
	if err != nil {
		return nil, err
	}
	page, _ := strconv.Atoi(q.Get("page"))
	limit := fmt.Sprintf(" LIMIT %d OFFSET %d", pageSize, max(0, page)*pageSize)
	grouped := q.Get("group") == "rule"
	cols := map[string]string{
		"rule": "f.rule COLLATE NATCMP", "sev": "sev", "epss": "epss", "first_seen": "f.first_seen", "signals": "kev*2+(f.fixed<>'')",
		"pkg": "(f.pkg||f.location) COLLATE NATCMP", "installed": "installed COLLATE NATCMP", "target": "t.name COLLATE NATCMP", "resolved_at": "resolved_at",
	}
	if grouped {
		cols = map[string]string{"rule": "f.rule COLLATE NATCMP", "sev": "sev", "epss": "epss", "first_seen": "MAX(f.first_seen)",
			"signals": "MAX(r.kev)*2+MAX(f.fixed<>'')", "pkg": "MIN(f.pkg) COLLATE NATCMP", "targets": "targets"}
	}
	order, err := orderBy(q, cols, "kev DESC,sev DESC,fixable DESC,epss DESC")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"page_size": pageSize}
	// Excluded targets keep their findings on their own page.
	from := fromFor(q)
	if grouped {
		out["total"], err = row(a.db, "SELECT COUNT(DISTINCT f.rule) n"+from+w, args...)
		if err != nil {
			return nil, err
		}
		out["items"], err = rows(a.db, `SELECT f.rule,f.class,MAX(f.sev) sev,MAX(r.title) title,MAX(r.kev) kev,MAX(r.epss) epss,MAX(r.cvss) cvss,COUNT(DISTINCT f.target_id) targets,
			COUNT(*) findings,MAX((f.fixed<>'')*(1+(f.location='' OR t.kind='dir'))) fixable,COUNT(DISTINCT CASE WHEN f.fixed<>'' AND (f.location='' OR t.kind='dir') THEN f.target_id END) fix_targets,MAX(`+noSource+`) no_source,GROUP_CONCAT(DISTINCT f.pkg) pkgs,MAX(f.first_seen) first_seen,MAX(`+isNew+`) is_new`+from+w+" GROUP BY f.rule ORDER BY "+order+",f.rule"+limit, args...)
		return out, err
	}
	if out["total"], err = row(a.db, "SELECT COUNT(*) n"+from+w, args...); err != nil {
		return nil, err
	}
	out["items"], err = rows(a.db, `SELECT f.id,f.rule,f.class,f.sev,f.pkg,f.eco,f.installed,f.fixed,f.status,f.location,f.message,f.first_seen,f.resolved_at,r.title,r.kev,r.epss,r.cvss,(f.fixed<>'')*(1+(f.location='')) fixable,`+noSource+` no_source,t.id target_id,t.name target,t.host_id,t.kind,1 targets,`+isNew+` is_new`+
		from+w+" ORDER BY "+order+",f.id"+limit, args...)
	return out, err
}

var csvFormula = regexp.MustCompile(`([;\t\r\n]\s*"?)([=+@-])`)

func csvSafe(s string) string {
	// A spreadsheet can run a cell that starts with one of these characters.
	// Some spreadsheets also start a new cell at a semicolon.
	s = csvFormula.ReplaceAllString(s, "$1'$2")
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (a *App) getCSV(w http.ResponseWriter, r *http.Request) (any, error) {
	where, args, err := filter(r.URL.Query())
	if err != nil {
		return nil, err
	}
	rs, err := a.db.Query(`SELECT t.kind,t.name,t.running>0,f.class,f.rule,CASE f.sev WHEN 4 THEN 'CRITICAL' WHEN 3 THEN 'HIGH' WHEN 2 THEN 'MEDIUM' WHEN 1 THEN 'LOW' ELSE 'UNKNOWN' END,
		f.pkg,f.installed,f.fixed,f.location,r.title,r.cvss,r.epss,r.kev,date(f.first_seen,'unixepoch'),COALESCE((SELECT h.name FROM hosts h WHERE h.id=t.host_id),?),f.status`+fromFor(r.URL.Query())+where+" ORDER BY f.sev DESC,t.name", append([]any{a.cfg.HostLabel}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="findings.csv"`)
	c := csv.NewWriter(w)
	head := []string{"target_type", "target", "running", "class", "id", "severity", "package", "installed", "fixed", "location", "title", "cvss", "epss", "kev", "first_seen", "host", "status"}
	c.Write(head)
	rec, ptr := make([]string, len(head)), make([]any, len(head))
	for i := range rec {
		ptr[i] = &rec[i]
	}
	for rs.Next() {
		if err := rs.Scan(ptr...); err != nil {
			return nil, err
		}
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		c.Write(rec)
	}
	c.Flush()
	if err := errors.Join(rs.Err(), c.Error()); err != nil {
		log.Printf("csv: %v", err)
	}
	return nil, nil
}

func (a *App) getRule(_ http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("id")
	v, err := row(a.db, "SELECT r.*,COALESCE((SELECT vector FROM vectors WHERE rule=r.id),'') vector,k.added kev_added,k.ransomware kev_ransomware,k.action kev_action FROM rules r LEFT JOIN kev k ON k.cve=r.id WHERE r.id=?", id)
	if err != nil {
		return nil, err
	}
	v["refs"] = json.RawMessage(v["refs"].(string))
	v["findings"], err = rows(a.db, `SELECT f.id,f.pkg,f.eco,f.installed,f.fixed,f.status,f.sev,f.location,f.message,f.first_seen,f.ignore_id,(SELECT u.at FROM urgent_since u WHERE u.finding_id=f.id) urgent_at,t.id target_id,t.name target,t.host_id,t.kind,t.running,t.in_use,t.exposed,t.os,t.image_name,t.containers,t.project,t.service,t.workdir,t.origin,t.update_state,l.idx layer_idx,l.command layer_command
		FROM findings f JOIN targets t ON t.id=f.target_id LEFT JOIN layers l ON l.target_id=t.id AND l.diff_id=f.layer AND f.layer<>'' WHERE f.rule=? AND f.resolved_at=0 AND t.present=1 AND t.enabled=1
		GROUP BY f.id ORDER BY t.exposed DESC,t.host_id>0,t.running DESC,t.in_use DESC,t.name LIMIT 500`, id)
	if err != nil {
		return nil, err
	}
	v["containers"], err = a.containersOf("t.enabled=1 AND t.id IN(SELECT target_id FROM findings WHERE rule=? AND resolved_at=0)", id)
	return v, err
}

func (a *App) getPackages(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	w, args := " WHERE t.present=1"+viewSQL(q), []any{}
	if s := q.Get("target"); s != "" {
		w = " WHERE (t.present=1 OR t.kind='candidate') AND p.target_id=?"
		args = append(args, s)
	}
	if s := q.Get("eco"); s != "" {
		w += " AND p.eco=?"
		args = append(args, s)
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		w += ` AND (p.name LIKE ? ESCAPE '\' OR p.src LIKE ? ESCAPE '\')`
		args = append(args, likeArg(s), likeArg(s))
	}
	page, _ := strconv.Atoi(q.Get("page"))
	order, err := orderBy(q, map[string]string{
		"name": "p.name COLLATE NATCMP", "version": "p.version COLLATE NATCMP", "eco": "p.eco", "layer": "layer_idx",
		"findings": "findings", "target": "t.name COLLATE NATCMP", "location": "p.location COLLATE NATCMP", "licenses": "p.licenses COLLATE NATCMP",
	}, "p.name,p.version,t.name")
	if err != nil {
		return nil, err
	}
	from := " FROM packages p JOIN targets t ON t.id=p.target_id" + w
	total, err := row(a.db, "SELECT COUNT(*) n"+from, args...)
	if err != nil {
		return nil, err
	}
	items, err := rows(a.db, "SELECT p.name,p.version,p.eco,p.location,p.licenses,t.id target_id,t.name target,t.host_id,t.kind,t.running,(SELECT idx FROM layers l WHERE l.target_id=t.id AND l.diff_id=p.layer LIMIT 1) layer_idx,"+
		"COALESCE((SELECT f.pkg FROM findings f WHERE f.target_id=t.id AND f.class='vuln' AND f.eco=p.eco AND f.pkg IN(p.src,p.name)"+open+"LIMIT 1),'') risk,"+
		"(SELECT COUNT(*) FROM findings f WHERE f.target_id=t.id AND f.class='vuln' AND f.eco=p.eco AND f.pkg=COALESCE(NULLIF(p.src,''),p.name)"+open+") findings"+
		from+fmt.Sprintf(" ORDER BY "+order+",p.rowid LIMIT %d OFFSET %d", pageSize, max(0, page)*pageSize), args...)
	return map[string]any{"total": total, "items": items, "page_size": pageSize}, err
}

// ---- Scans ----

func (a *App) getScans(_ http.ResponseWriter, r *http.Request) (any, error) {
	return rows(a.db, `SELECT s.*,t.name,t.host_id,t.kind FROM scans s JOIN targets t ON t.id=s.target_id WHERE 1=1`+hostSQL(r.URL.Query())+`
		ORDER BY CASE s.status WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END,CASE WHEN s.status='queued' THEN s.id END,s.finished_at DESC,s.id DESC LIMIT 300`)
}

func (a *App) postScan(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Target int64 `json:"target"`
		All    bool  `json:"all"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if err := a.refresh(r.Context()); err != nil {
		log.Printf("local agent: %v", err)
	}
	if in.All {
		n, err := a.queueAll("manual (all)", a.user(r))
		if err == nil {
			note(r, "All targets (%d)", n)
		}
		return map[string]any{"queued": n}, err
	}
	name, err := a.targetName(in.Target)
	if err != nil {
		return nil, err
	}
	var ready int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM targets t WHERE t.id=?"+hasContent, in.Target).Scan(&ready); err != nil {
		return nil, err
	}
	if ready == 0 {
		return nil, bad("The agent did not send the contents of this target yet.")
	}
	if err := a.queueOne(in.Target, "manual", a.user(r)); err != nil {
		return nil, err
	}
	note(r, "%s", name)
	return okay, nil
}

func (a *App) cancelScan(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.QueryRow("SELECT ("+fullName+" WHERE t.id=s.target_id) FROM scans s WHERE s.id=?", id).Scan(&name); err != nil {
		return nil, err
	}
	res, err := a.db.Exec("UPDATE scans SET status='canceled',finished_at=? WHERE id=? AND status='queued'", common.Now(), id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	a.mu.Lock()
	if a.currentID == id && a.cancelCurrent != nil {
		a.cancelCurrent()
		n = 1
	}
	a.mu.Unlock()
	if n > 0 {
		note(r, "%s", name)
	}
	return okay, nil
}

// ---- Exceptions ----

// ignoreText describes a row of the table ignores.
const ignoreText = "trim(rule||' '||pkg)||' for '||COALESCE((" + fullName + " WHERE t.id=target_id),'all targets')||'. Reason: '||reason"

// endDate examines the reason and the duration of an exception or an exclusion. 0 is no end date.
func endDate(reason *string, days int64) (int64, error) {
	*reason = strings.TrimSpace(*reason)
	if *reason == "" || len(*reason) > 2000 {
		return 0, bad("Enter a reason with a maximum of 2000 characters.")
	}
	if days < 0 || days > 3650 {
		return 0, bad("The duration is not valid.")
	}
	if days == 0 {
		return 0, nil
	}
	return common.Now() + days*86400, nil
}

func untilText(t int64) string {
	if t == 0 {
		return "without an end date"
	}
	return "until " + time.Unix(t, 0).Format("2006-01-02")
}

// fullName is the name of a target, with its host if this is a different server.
const fullName = "SELECT t.name||CASE WHEN t.kind<>'host' AND h.id>0 THEN ' on '||h.name ELSE '' END FROM targets t LEFT JOIN hosts h ON h.id=t.host_id"

func (a *App) targetName(id int64) (name string, err error) {
	err = a.db.QueryRow(fullName+" WHERE t.id=?", id).Scan(&name)
	return name, err
}

func (a *App) getExclusions(http.ResponseWriter, *http.Request) (any, error) {
	return rows(a.db, "SELECT id,kind,name,host_id,excluded_reason,excluded_by,excluded_at,excluded_until FROM targets WHERE enabled=0 AND present=1 ORDER BY name")
}

func (a *App) getIgnores(http.ResponseWriter, *http.Request) (any, error) {
	return rows(a.db, `SELECT i.*,t.name target,t.host_id,t.kind,r.title,(SELECT COUNT(*) FROM findings f JOIN targets x ON x.id=f.target_id WHERE f.ignore_id=i.id AND f.resolved_at=0 AND x.present=1) findings
		FROM ignores i LEFT JOIN targets t ON t.id=i.target_id LEFT JOIN rules r ON r.id=i.rule ORDER BY i.id DESC`)
}

func (a *App) addIgnore(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Rule   string `json:"rule"`
		Pkg    string `json:"pkg"`
		Target int64  `json:"target"`
		Reason string `json:"reason"`
		Days   int64  `json:"days"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if in.Rule == "" {
		return nil, bad("An exception needs a finding.")
	}
	exp, err := endDate(&in.Reason, in.Days)
	if err != nil {
		return nil, err
	}
	var tid any
	where := "all targets"
	if in.Target > 0 {
		tid = in.Target
		if where, err = a.targetName(in.Target); err != nil {
			return nil, err
		}
	}
	if _, err := a.db.Exec("INSERT INTO ignores(rule,pkg,target_id,reason,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?)", in.Rule, in.Pkg, tid, in.Reason, a.user(r), common.Now(), exp); err != nil {
		return nil, err
	}
	note(r, "%s for %s, %s. Reason: %s", strings.TrimSpace(in.Rule+" "+in.Pkg), where, untilText(exp), in.Reason)
	if err := applyIgnores(a.db); err != nil {
		return nil, err
	}
	return okay, a.snapshot()
}

func (a *App) deleteIgnore(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	i, err := row(a.db, "DELETE FROM ignores WHERE id=? RETURNING "+ignoreText+" detail", id)
	if err != nil {
		return nil, err
	}
	note(r, "%s", i["detail"])
	if err := applyIgnores(a.db); err != nil {
		return nil, err
	}
	return okay, a.snapshot()
}

// ---- Settings ----

var settingRules = map[string]*regexp.Regexp{
	requireTOTP:       regexp.MustCompile(`^[01]$`),
	"rescan_hours":    regexp.MustCompile(`^(0|6|12|24|72|168)$`),
	"rescan_time":     regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`),
	"scan_scope":      regexp.MustCompile(`^(all|in_use)$`),
	"auto_scan":       regexp.MustCompile(`^[01]$`),
	"scan_secrets":    regexp.MustCompile(`^[01]$`),
	"scan_runtimes":   regexp.MustCompile(`^[01]$`),
	"scan_upgrades":   regexp.MustCompile(`^[01]$`),
	"check_updates":   regexp.MustCompile(`^[01]$`),
	"scan_compromise": regexp.MustCompile(`^[01]$`),
	"scan_misconfig":  regexp.MustCompile(`^[01]$`),
}

func (a *App) getSettings(http.ResponseWriter, *http.Request) (any, error) {
	out := map[string]string{}
	for k := range settingRules {
		out[k] = a.setting(k)
	}
	out["timezone"] = time.Now().Format("MST (-07:00)")
	return out, nil
}

func (a *App) putSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	var in map[string]string
	if err := body(r, &in); err != nil {
		return nil, err
	}
	for k, v := range in {
		if re := settingRules[k]; re == nil || !re.MatchString(v) {
			return nil, bad("invalid value for %s", k)
		}
	}
	var changes []string
	for _, k := range slices.Sorted(maps.Keys(in)) {
		old := a.setting(k)
		if old == in[k] {
			continue
		}
		if err := a.setSetting(k, in[k]); err != nil {
			return nil, err
		}
		changes = append(changes, fmt.Sprintf("%s: %s → %s", k, old, in[k]))
		note(r, "%s", strings.Join(changes, ", "))
	}
	if in["check_updates"] == "0" {
		// Without the check, the earlier result becomes wrong.
		if _, err := a.db.Exec("UPDATE targets SET update_state='',update_checked=0,upgrade_checked=0; DELETE FROM upgrades"); err != nil {
			return nil, err
		}
	}
	return a.getSettings(w, r)
}

// ---- Registries ----

var registryHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

func (a *App) getRegistries(http.ResponseWriter, *http.Request) (any, error) {
	cs, err := a.credentials()
	if err != nil {
		return nil, err
	}
	out := []credential{}
	for _, c := range cs {
		c.Password = "" // The API never sends a password.
		out = append(out, c)
	}
	return out, nil
}

func (a *App) addRegistry(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Host     string `json:"host"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	c := credential{Host: hostFromKey(strings.ToLower(strings.TrimSpace(in.Host))), User: strings.TrimSpace(in.User), Password: strings.TrimSpace(in.Password)}
	if !registryHost.MatchString(c.Host) || !strings.Contains(c.Host, ".") {
		return nil, bad("This is not a valid registry. Example: ghcr.io")
	}
	if c.User == "" || c.Password == "" || strings.Contains(c.User, ":") {
		return nil, bad("Enter a user name and a password or token.")
	}
	if err := checkLogin(r.Context(), c); err != nil {
		return nil, bad("The login failed: %v", err)
	}
	if err := a.saveCredential(c); err != nil {
		return nil, err
	}
	note(r, "%s, user %s", c.Host, c.User) // Never the password.
	// Images that had no access before get a new check.
	_, err := a.db.Exec("UPDATE targets SET update_checked=0,upgrade_checked=0 WHERE update_state='no_access' OR kind='registry'")
	return okay, err
}

func (a *App) deleteRegistry(_ http.ResponseWriter, r *http.Request) (any, error) {
	host := r.PathValue("host")
	cs, err := a.storedCredentials()
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(cs, func(c credential) bool { return c.Host == host }) {
		return nil, common.Fail(404, "There is no saved login for this registry.")
	}
	if err := a.saveCredential(credential{Host: host}); err != nil {
		return nil, err
	}
	note(r, "%s", host)
	return okay, nil
}

func (a *App) getTags(_ http.ResponseWriter, r *http.Request) (any, error) {
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	if !imageRef.MatchString(ref) {
		return nil, bad("This is not a valid image reference.")
	}
	tags, err := a.remoteTags(r.Context(), docker.ParseName(ref))
	if err != nil {
		return nil, bad("%v", err)
	}
	return map[string]any{"tags": tags[:min(len(tags), 200)]}, nil
}
