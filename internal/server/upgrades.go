package server

import (
	"cmp"
	"context"
	"errors"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// This file finds newer versions of an image, for example node:24 for node:20.
// The candidates get a scan from the registry. They are targets of the kind "candidate"
// with present=0, so they do not appear in the inventory or in the counts.

const candidateKind = "candidate"

// isRemote tells if the scanners read the target from its registry.
func isRemote(kind string) bool { return kind == "registry" || kind == candidateKind }

// repoProducts connects official images with the product names of endoflife.date.
var repoProducts = map[string]string{
	"node": "nodejs", "php": "php", "python": "python", "redis": "redis", "postgres": "postgresql", "nginx": "nginx", "mariadb": "mariadb", "mysql": "mysql",
	"golang": "go", "ruby": "ruby", "httpd": "apache-http-server", "traefik": "traefik", "haproxy": "haproxy", "memcached": "memcached",
	"debian": "debian", "alpine": "alpine", "ubuntu": "ubuntu",
}

var tagParts = regexp.MustCompile(`^(v?)(\d+(?:\.\d+)*)([-_].*)?$`)

// newerTags returns the tags with the same form as the current tag and a higher version, newest first.
// eol has the end of support for each release cycle. If it is empty, only the newest tag is a candidate.
func newerTags(current string, tags []string, eol map[string]string, today string) []string {
	cur := tagParts.FindStringSubmatch(current)
	if cur == nil {
		return nil
	}
	cycles := map[string]bool{}
	for c := range eol {
		cycles[c] = true
	}
	major := func(v string) int { n, _ := strconv.Atoi(strings.Split(v, ".")[0]); return n }
	var found []string
	for _, t := range tags {
		m := tagParts.FindStringSubmatch(t)
		if m == nil || m[1] != cur[1] || m[3] != cur[3] || strings.Count(m[2], ".") != strings.Count(cur[2], ".") || naturalCompare(m[2], cur[2]) <= 0 {
			continue
		}
		if major(m[2]) >= 1000 && major(cur[2]) < 1000 {
			continue // This is a date and not a version.
		}
		found = append(found, t)
	}
	slices.SortFunc(found, func(x, y string) int { return naturalCompare(y, x) })
	if len(eol) == 0 {
		return found[:min(1, len(found))]
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range found {
		c := matchCycle(tagParts.FindStringSubmatch(t)[2], cycles)
		if c == "" || seen[c] || (eol[c] != "" && eol[c] <= today) {
			continue
		}
		seen[c] = true
		if out = append(out, t); len(out) == 3 {
			break
		}
	}
	return out
}

func (a *App) cycleEnds(n docker.ImageName) (map[string]string, error) {
	out := map[string]string{}
	official, ok := strings.CutPrefix(n.Repo, "library/")
	if !ok || n.Host != docker.Hub || repoProducts[official] == "" {
		return out, nil
	}
	rs, err := rows(a.db, "SELECT cycle,eol FROM lifecycles WHERE product=?", repoProducts[official])
	for _, r := range rs {
		out[r["cycle"].(string)] = r["eol"].(string)
	}
	return out, err
}

// withNewTag replaces the tag of a reference and keeps the short form of the name.
func withNewTag(ref, tag string) string {
	ref = docker.WithTag(ref)
	return ref[:strings.LastIndex(ref, ":")+1] + tag
}

// checkUpgrades asks the registries for newer versions, one time each day.
func (a *App) checkUpgrades(ctx context.Context) error {
	ts, err := rows(a.db, `SELECT id,name,host_id FROM targets
		WHERE present=1 AND enabled=1 AND upgrade_checked<? AND (kind='registry' OR (kind='image' AND origin='registry'))
		ORDER BY host_id>0,in_use DESC,id`, common.Now()-20*3600)
	if err != nil {
		return err
	}
	allowed, err := a.knownRegistries()
	if err != nil {
		return err
	}
	end := time.Now().Add(remoteTime)
	type answer struct {
		tags []string
		err  error
	}
	known := map[string]answer{} // Many targets use the same repository.
	for _, t := range ts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.setting("check_updates") != "1" {
			return nil
		}
		name, checked := t["name"].(string), common.Now()
		var found []string
		n, remote := docker.ParseName(name), t["host_id"].(int64) != 0
		if remote && time.Now().After(end) {
			return nil // The next check continues with the others.
		}
		if (!remote || allowed[n.Host]) && !strings.Contains(name, "@") && tagParts.MatchString(n.Tag) {
			r, ok := known[n.Host+"/"+n.Repo]
			if !ok {
				r.tags, r.err = a.remoteTags(ctx, n)
				// Only these tags can be a newer version. All others only use memory.
				r.tags = slices.DeleteFunc(r.tags, func(s string) bool { return !tagParts.MatchString(s) })
				r.tags = slices.Clip(slices.Clone(r.tags))
				known[n.Host+"/"+n.Repo] = r
				time.Sleep(200 * time.Millisecond)
			}
			if r.err != nil && !errors.Is(r.err, errNoAccess) && !errors.Is(r.err, errBadLogin) {
				log.Printf("newer versions of %q: %v", name, r.err)
				a.db.Exec("UPDATE targets SET upgrade_checked=? WHERE id=?", checked-19*3600, t["id"])
				continue // Keep the earlier result and try again in one hour.
			}
			eol, err := a.cycleEnds(n)
			if err != nil {
				return err
			}
			found = newerTags(n.Tag, r.tags, eol, time.Now().Format("2006-01-02"))
		}
		if err := a.saveUpgrades(t["id"].(int64), name, found, checked); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) saveUpgrades(id int64, name string, tags []string, checked int64) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM upgrades WHERE target_id=?", id); err != nil {
		return err
	}
	for i, tag := range tags {
		if _, err := tx.Exec("INSERT INTO upgrades VALUES(?,?,?)", id, withNewTag(name, tag), i); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE targets SET upgrade_checked=? WHERE id=?", checked, id); err != nil {
		return err
	}
	return tx.Commit()
}

// queueUpgrades scans the candidates of images that are in use and end of life, one time each week.
// The user starts all other scans of candidates, also for images of other hosts: an attacker on such a host
// can report each name.
func (a *App) queueUpgrades() error {
	// Candidates that no target needs become old, and the housekeeping deletes them.
	if _, err := a.db.Exec(`UPDATE targets SET last_seen=?
		WHERE kind='candidate' AND last_seen<?
		AND name IN(SELECT u.name FROM upgrades u JOIN targets t ON t.id=u.target_id WHERE t.present=1 AND t.enabled=1)`, common.Now(), common.Now()-86400); err != nil {
		return err
	}
	if a.setting("scan_upgrades") != "1" {
		return nil
	}
	ns, err := rows(a.db, `SELECT DISTINCT u.name FROM upgrades u JOIN targets t ON t.id=u.target_id
		WHERE t.host_id=0 AND t.present=1 AND t.enabled=1 AND t.in_use=1 AND (t.kind='registry' OR t.origin='registry') AND `+eolPast+`
		AND NOT EXISTS(SELECT 1 FROM targets c JOIN scans s ON s.target_id=c.id WHERE c.kind='candidate' AND c.name=u.name AND s.queued_at>?)`, common.Now()-7*86400)
	if err != nil {
		return err
	}
	for _, n := range ns {
		if err := a.queueCandidate(n["name"].(string), "newer version", ""); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) queueCandidate(name, trigger, by string) error {
	var id int64
	if err := a.db.QueryRow(`INSERT INTO targets(kind,name,present,first_seen,last_seen) VALUES('candidate',?,0,?,?)
		ON CONFLICT(host_id,kind,name) DO UPDATE SET last_seen=excluded.last_seen RETURNING id`, name, common.Now(), common.Now()).Scan(&id); err != nil {
		return err
	}
	return a.queueOne(id, trigger, by)
}

func (a *App) postUpgrades(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Target int64 `json:"target"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	name, err := a.targetName(in.Target)
	if err != nil {
		return nil, err
	}
	ns, err := rows(a.db, "SELECT name FROM upgrades WHERE target_id=? ORDER BY pos", in.Target)
	if err != nil {
		return nil, err
	}
	for _, n := range ns {
		if err := a.queueCandidate(n["name"].(string), "manual", a.user(r)); err != nil {
			return nil, err
		}
	}
	if len(ns) > 0 {
		note(r, "%s (%d)", name, len(ns))
	}
	return map[string]int{"queued": len(ns)}, nil
}

// upgradeList returns the images with a newer version. If id is not zero, it returns only this target.
func (a *App) upgradeList(scope string, id int64) ([]map[string]any, error) {
	const counts = "(SELECT f.target_id," + sevCount + ",COUNT(*) total FROM findings f WHERE f.class='vuln'" + open + "GROUP BY 1)"
	rs, err := rows(a.db, `SELECT t.id,t.name,t.host_id,t.kind,t.running,t.in_use,t.exposed,t.last_scan_at,`+eolPast+` eol,
		COALESCE(x.critical,0) critical,COALESCE(x.high,0) high,COALESCE(x.total,0) total,
		u.name c_name,COALESCE(c.id,0) c_id,COALESCE(c.last_scan_at,0) c_scan,COALESCE(c.last_error,'') c_error,
			COALESCE(y.critical,0) c_critical,COALESCE(y.high,0) c_high,COALESCE(y.total,0) c_total,
		COALESCE((SELECT s.status FROM scans s WHERE s.target_id=c.id AND s.status IN('queued','running') LIMIT 1),'') c_status
		FROM upgrades u JOIN targets t ON t.id=u.target_id LEFT JOIN targets c ON c.kind='candidate' AND c.name=u.name
		LEFT JOIN `+counts+` x ON x.target_id=t.id LEFT JOIN `+counts+` y ON y.target_id=c.id
		WHERE t.present=1 AND t.enabled=1 AND (t.kind='registry' OR t.origin='registry') AND (?1=0 OR t.id=?1)`+scope+" ORDER BY t.id,u.pos", id)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, r := range rs {
		if len(out) == 0 || out[len(out)-1]["id"] != r["id"] {
			t := map[string]any{"candidates": []map[string]any{}}
			for k, v := range r {
				if !strings.HasPrefix(k, "c_") {
					t[k] = v
				}
			}
			out = append(out, t)
		}
		c := map[string]any{}
		for k, v := range r {
			if s, ok := strings.CutPrefix(k, "c_"); ok {
				c[s] = v
			}
		}
		t := out[len(out)-1]
		t["candidates"] = append(t["candidates"].([]map[string]any), c)
	}
	n := func(m map[string]any, k string) int64 { v, _ := m[k].(int64); return v }
	slices.SortStableFunc(out, func(x, y map[string]any) int {
		return cmp.Or(cmp.Compare(n(y, "eol"), n(x, "eol")), cmp.Compare(n(y, "critical"), n(x, "critical")), cmp.Compare(n(y, "high"), n(x, "high")))
	})
	return out, nil
}

// ---- Map ----

// getGraph returns the paths from each target to one CVE, to one package, or to all urgent findings.
// The list has no limit: the page says that it shows all paths, and it folds long lists.
func (a *App) getGraph(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	cond, args := urgent, []any{}
	if s := q.Get("cve"); s != "" {
		cond, args = "f.rule=?", []any{s}
	} else if s := q.Get("pkg"); s != "" {
		cond, args = "f.class='vuln' AND f.pkg=? AND f.eco=?", []any{s, q.Get("eco")}
	}
	return rows(a.db, "SELECT f.target_id,f.class,f.pkg,f.eco,f.rule,MAX(f.sev) sev,r.title,r.kev,r.epss,MAX(f.fixed<>'') fixable"+fromOpen+open+viewSQL(q)+
		" AND "+cond+" GROUP BY f.target_id,f.pkg,f.eco,f.rule ORDER BY f.class='compromise' DESC,r.kev DESC,sev DESC,r.epss DESC", args...)
}

// getGraphTarget returns the packages of one target with their risk.
func (a *App) getGraphTarget(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return rows(a.db, `SELECT f.class,CASE WHEN f.class='vuln' THEN f.pkg ELSE '' END pkg,CASE WHEN f.class='vuln' THEN f.eco
		ELSE '' END eco,`+sevCount+`,
		COUNT(*) total,
		COUNT(DISTINCT CASE WHEN `+urgent+` THEN f.rule END) urgent,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable
		FROM findings f JOIN rules r ON r.id=f.rule WHERE f.target_id=?`+open+`GROUP BY 1,2,3
			ORDER BY urgent DESC,critical DESC,high DESC,total DESC,2`, id)
}
