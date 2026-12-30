package server

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func (a *App) getStatus(_ http.ResponseWriter, r *http.Request) (any, error) {
	queue, err := row(a.db, "SELECT COUNT(CASE WHEN status='queued' THEN 1 END) queued,COALESCE(MAX(finished_at),0) last_finished FROM scans")
	if err != nil {
		return nil, err
	}
	cur, err := rows(a.db, `SELECT s.id,s.target_id,t.name,t.kind,t.host_id,s.started_at FROM scans s
		JOIN targets t ON t.id=s.target_id WHERE s.status='running' ORDER BY s.started_at,s.id`)
	if err != nil {
		return nil, err
	}
	var reading int
	a.mu.Lock()
	queue["docker_error"] = a.dockerErr
	a.mu.Unlock()
	// The local agent reads each new image one time before its first scan.
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM targets t
		WHERE t.host_id=0 AND t.present=1 AND t.enabled=1 AND t.kind IN('image','dir') AND t.sbom_id<>t.image_id
		AND t.last_error=''` + scopeSQL(a.setting("scan_scope"))).Scan(&reading); err != nil {
		return nil, err
	}
	queue["reading"] = reading
	// The page of a target shows its own scan.
	if id, err := strconv.ParseInt(r.URL.Query().Get("target"), 10, 64); err == nil {
		var status string
		if err := a.db.QueryRow("SELECT status FROM scans WHERE target_id=? AND status IN('queued','running') LIMIT 1", id).Scan(&status); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		queue["target_scan"] = status
	}
	queue["running"] = cur
	queue["user"] = a.user(r)
	queue["admin"] = a.isAdmin(r)
	queue["totp"] = current(r).TOTP
	if err := a.labels(queue); err != nil {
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
	c, err := row(a.db, `SELECT (SELECT COUNT(*) FROM rules r WHERE EXISTS(SELECT 1 FROM findings f INDEXED BY findings_rule CROSS JOIN targets t ON t.id=f.target_id
			WHERE f.rule=r.id AND t.present=1 AND t.enabled=1`+open+viewSQL(q)+`)) findings,
		(SELECT COUNT(*) FROM targets t WHERE t.present=1 AND t.enabled=1`+viewSQL(q)+`) inventory,
		(SELECT COUNT(*) FROM `+shownHosts(q)+`) hosts,(SELECT COUNT(DISTINCT CASE WHEN i.batch=0 THEN -i.id ELSE i.batch END)
			FROM ignores i LEFT JOIN targets t ON t.id=i.target_id WHERE t.id IS NULL OR 1=1`+hostSQL(q)+`) exceptions`)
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

func (a *App) getSummary(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	scope, scopeName := viewSQL(q), "all"
	if q.Get("scope") == "in_use" {
		scopeName = "in_use"
	}
	// Each host has its own counts, so a group is the sum of its hosts.
	trendOf := "scope=?1"
	if hostSQL(q) != "" {
		trendOf = "scope IN(SELECT ?1||'@'||x.host_id FROM (SELECT host_id FROM " + shownHosts(q) + ") x)"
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
	one("counts", "SELECT "+sevCount+`,COUNT(*) total,COUNT(DISTINCT f.rule) rules,
		COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable,COUNT(CASE WHEN f.fixed<>'' AND f.sev>=3 THEN 1 END) fixable_high,`+
		`COUNT(CASE WHEN f.fixed='' AND f.class='vuln' THEN 1 END) nofix,
			COUNT(CASE WHEN f.class='compromise' THEN 1 END) compromise,COUNT(CASE WHEN f.class='container' THEN 1 END) container,
			COUNT(CASE WHEN f.class='hardening' THEN 1 END) hardening,`+
		"COUNT(DISTINCT CASE WHEN "+urgent+" THEN f.rule END) urgent,COUNT(DISTINCT CASE WHEN r.kev=1 THEN f.rule END) kev,"+
		"COUNT(CASE WHEN f.class='secret' THEN 1 END) secrets,COUNT(CASE WHEN f.class='misconfig' THEN 1 END) misconfigs,"+
		"COUNT(CASE WHEN f.class='vuln' THEN 1 END) vulns,COUNT(CASE WHEN "+isNew+" THEN 1 END) new,COUNT(CASE WHEN "+isNew+" AND f.sev>=3 THEN 1 END) new_high"+fromOpen+open+scope)
	many("split", "SELECT CASE WHEN f.fixed='' AND f.class='vuln' THEN 'no' WHEN "+upstream+" THEN 'upstream' ELSE 'can' END fix,"+sevCount+fromOpen+open+scope+` GROUP BY 1
		ORDER BY 1`)
	one("resolved", "SELECT COUNT(*) n"+fromOpen+"AND f.resolved_at>=unixepoch()-7*86400"+scope)
	one("targets", "SELECT COUNT(*) total,COUNT(CASE WHEN last_scan_at>0 THEN 1 END) scanned,COUNT(CASE WHEN "+eolPast+` THEN 1 END) eol,
		COUNT(CASE WHEN `+eolSoon+` THEN 1 END) eol_soon,COUNT(CASE WHEN t.update_state='available' THEN 1 END) updates,
		COUNT(CASE WHEN `+abandoned+` THEN 1 END) abandoned,COUNT(CASE WHEN t.wanted_image<>'' THEN 1 END) stale,
		COUNT(CASE WHEN t.exposed=1 AND t.kind='container' THEN 1 END) exposed,COUNT(CASE WHEN last_error<>'' THEN 1 END) failed,
		COUNT(CASE WHEN `+unchecked+` THEN 1 END) unchecked,COUNT(CASE WHEN running>0 THEN 1 END) running FROM targets t
		WHERE present=1 AND enabled=1`+scope)
	many("fix_first", `SELECT f.rule,f.class,MAX(f.sev) sev,MAX(r.title) title,MAX(r.kev) kev,MAX(r.epss) epss,
		COUNT(DISTINCT f.target_id) targets,COUNT(DISTINCT CASE WHEN t.in_use=1 THEN f.target_id END) in_use,
		MAX((f.fixed<>'')*(1+(f.location='' OR t.kind='dir'))) fixable,
		COUNT(DISTINCT CASE WHEN f.fixed<>'' AND (f.location='' OR t.kind='dir') THEN f.target_id END) fix_targets,MAX(`+noSource+") no_source,MAX(t.exposed) exposed,NOT MAX("+remote+") local,MAX("+newlyUrgent+") newly,GROUP_CONCAT(DISTINCT f.pkg) pkgs"+
		fromOpen+open+scope+" AND "+urgent+` GROUP BY f.rule ORDER BY f.class='compromise' DESC,local,kev DESC,exposed DESC,
			in_use>0 DESC,fixable DESC,epss DESC LIMIT 8`)
	many("top_targets", "SELECT t.id,t.name,t.host_id,t.kind,t.in_use,t.running,t.exposed,"+eolPast+" eol,"+sevCount+fromOpen+open+scope+` GROUP BY t.id
		ORDER BY critical DESC,high DESC LIMIT 8`)
	many("trend", `SELECT * FROM (SELECT day,SUM(critical) critical,SUM(high) high,SUM(medium) medium,SUM(low) low,
		SUM(fixable) fixable FROM snapshots WHERE `+trendOf+" GROUP BY day ORDER BY day DESC LIMIT 90) ORDER BY day", scopeName)
	one("unused", "SELECT COUNT(*) n,(SELECT COUNT(*)"+fromOpen+open+"AND t.in_use=0"+hostSQL(q)+`) findings FROM targets t
		WHERE present=1 AND enabled=1 AND in_use=0`+hostSQL(q))
	if err == nil {
		out["fix_times"], err = a.fixTimes(scope)
	}
	return out, err
}
