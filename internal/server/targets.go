package server

import (
	"cmp"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

func (a *App) getTargets(_ http.ResponseWriter, r *http.Request) (any, error) {
	ts, err := rows(a.db, `SELECT t.id,t.kind,t.name,t.image_id,t.size,t.created,t.containers,t.running,t.in_use,t.enabled,t.os,`+eolPast+` eol,`+notice+` notice,`+stuck+` stuck,
		t.exposed,t.image_name,t.origin,t.update_state,t.warning,t.last_scan_at,t.last_error,t.pkg_count,t.project,t.service,
		t.workdir,t.wanted_image,t.host_id,COALESCE(u.n,0) urgent,COALESCE(re.port,0) port,COALESCE(re.choice,'') choice,
		COALESCE(c.critical,0) critical,COALESCE(c.high,0) high,COALESCE(c.medium,0) medium,COALESCE(c.low,0) low,
			COALESCE(c.unknown,0) unknown,COALESCE(c.fixable,0) fixable,COALESCE(c.new,0) new,
		(SELECT s.status FROM scans s WHERE s.target_id=t.id AND s.status IN('queued','running') LIMIT 1) scan_status
		FROM targets t LEFT JOIN (SELECT f.target_id,`+sevCount+`,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable,COUNT(CASE WHEN `+isNew+` THEN 1 END) new
			FROM findings f WHERE 1=1`+open+`GROUP BY f.target_id) c ON c.target_id=t.id
		LEFT JOIN (SELECT f.target_id,COUNT(DISTINCT f.rule) n FROM findings f JOIN rules r ON r.id=f.rule WHERE `+urgent+open+`GROUP BY 1) u ON u.target_id=t.id
			LEFT JOIN reach re ON re.target_id=t.id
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
	more, err := row(a.db, "SELECT "+notice+" notice,"+stuck+" stuck,"+acceptedOS+" eol_accepted FROM targets t WHERE t.id=?", id)
	if err != nil {
		return nil, err
	}
	t["notice"], t["stuck"], t["eol_accepted"] = more["notice"], more["stuck"], more["eol_accepted"]
	products, err := rows(a.db, `SELECT p.name,p.version,l.eol,l.latest,l.eol<>'' AND l.eol<=date('now') past,l.eol<>''
		AND l.eol<=date('now','+180 days') soon,`+acceptedEOL+` accepted FROM target_products p
		JOIN lifecycles l ON l.product=p.product AND l.cycle=p.cycle WHERE p.target_id=? ORDER BY l.eol='',l.eol`, id)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"target": t, "products": products}
	if t["kind"] == "host" {
		u := a.readUpdates(t["host_id"].(int64))
		out["services"], out["services_at"] = u.Services, u.ServicesAt // null: not examined
	}
	if out["reach"], err = a.containersOf("t.id=?", id); err != nil {
		return nil, err
	}
	if out["counts"], err = row(a.db, "SELECT "+sevCount+`,COUNT(*) total,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable,
		COUNT(CASE WHEN f.class='vuln' THEN 1 END) vulns,COUNT(CASE WHEN f.class='compromise' THEN 1 END) compromise,
		COUNT(CASE WHEN f.class='container' THEN 1 END) container,COUNT(CASE WHEN f.class='hardening' THEN 1 END) hardening,
		COUNT(CASE WHEN f.class='secret' THEN 1 END) secrets,COUNT(CASE WHEN f.class='misconfig' THEN 1 END) misconfigs,COUNT(CASE WHEN `+isNew+` THEN 1 END) new,
			COUNT(DISTINCT CASE WHEN f.class='vuln' AND `+urgent+` THEN f.rule END) urgent
		FROM findings f JOIN rules r ON r.id=f.rule WHERE f.target_id=?`+open, id); err != nil {
		return nil, err
	}
	if out["trend"], err = a.targetTrend(id, time.Now()); err != nil {
		return nil, err
	}
	layers, err := rows(a.db, `SELECT l.idx,l.diff_id,l.size,l.command,l.created,
		(SELECT COUNT(*) FROM packages p WHERE p.target_id=l.target_id AND p.layer=l.diff_id) packages,
		COALESCE(c.critical,0) critical,COALESCE(c.high,0) high,COALESCE(c.medium,0) medium,COALESCE(c.low,0) low,
			COALESCE(c.unknown,0) unknown,COALESCE(c.total,0) total
		FROM layers l LEFT JOIN (SELECT f.layer,`+sevCount+`,COUNT(*) total FROM findings f WHERE f.target_id=?1`+open+`GROUP BY f.layer) c ON c.layer=l.diff_id
			WHERE l.target_id=?1 ORDER BY l.idx`, id)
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
		base, err := rows(a.db, `SELECT id,name,length(diff_ids)-length(replace(diff_ids,',',''))+1 layers,`+notice+` notice
			FROM targets t WHERE id<>? AND host_id=? AND present=1 AND diff_ids<>''
			AND substr(?,1,length(diff_ids)+1)=diff_ids||',' ORDER BY length(diff_ids) DESC,name LIMIT 1`, id, t["host_id"], diff)
		if err != nil {
			return nil, err
		}
		if len(base) > 0 {
			out["base"] = base[0]
		}
		if out["derived"], err = rows(a.db, `SELECT id,name FROM targets
			WHERE id<>? AND host_id=? AND present=1 AND substr(diff_ids,1,?)=? ORDER BY name LIMIT 50`, id, t["host_id"], len(diff)+1, diff+","); err != nil {
			return nil, err
		}
	}
	if out["ecosystems"], err = rows(a.db, "SELECT eco,COUNT(*) n FROM packages WHERE target_id=? GROUP BY eco ORDER BY n DESC", id); err != nil {
		return nil, err
	}
	// Connect a container with its image, and an image with its containers.
	if out["related"], err = rows(a.db, "SELECT id,kind,name,(SELECT COUNT(*) FROM findings f WHERE f.target_id=t.id"+open+`) findings,
		(SELECT COUNT(*) FROM findings f WHERE f.target_id=t.id AND f.sev=4`+open+`) critical FROM targets t
		WHERE present=1 AND host_id=?4 AND ((?1='container' AND kind='image' AND name IN(?2,?2||':latest'))
		OR (?1='image' AND kind='container' AND (image_name=?3 OR image_name||':latest'=?3))) ORDER BY name`,
		t["kind"], t["image_name"], t["name"], t["host_id"]); err != nil {
		return nil, err
	}
	out["scans"], err = rows(a.db, "SELECT * FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 30", id)
	_, statErr := os.Stat(a.reportPath(id))
	out["has_report"] = statErr == nil
	return out, err
}

type trendDay struct {
	Day      string `json:"day"`
	Critical int64  `json:"critical"`
	High     int64  `json:"high"`
	Medium   int64  `json:"medium"`
	Low      int64  `json:"low"`
	Fixable  int64  `json:"fixable"`
}

// targetTrend counts the findings at the end of each day, from the first scan or for the last 90 days. The findings have
// all data for this, because housekeeping keeps the resolved ones for the same time. Thus the last day has the same
// numbers as the page. The accepted findings are missing on all days.
func (a *App) targetTrend(id int64, now time.Time) ([]trendDay, error) {
	var first int64
	if err := a.db.QueryRow(`SELECT COALESCE(MIN(x),0) FROM (SELECT MIN(finished_at) x FROM scans WHERE target_id=?1 AND status='done'
		UNION ALL SELECT MIN(first_seen) FROM findings WHERE target_id=?1 UNION ALL SELECT last_scan_at FROM targets WHERE id=?1 AND last_scan_at>0)`, id).Scan(&first); err != nil {
		return nil, err
	}
	out := []trendDay{}
	if first == 0 {
		return out, nil
	}
	groups, err := rows(a.db, `SELECT first_seen,resolved_at,sev,fixed<>'' fixable,COUNT(*) n FROM findings
		WHERE target_id=? AND ignore_id=0 GROUP BY 1,2,3,4`, id)
	if err != nil {
		return nil, err
	}
	for back := 89; back >= 0; back-- {
		end := time.Date(now.Year(), now.Month(), now.Day()-back+1, 0, 0, 0, 0, now.Location())
		if end.Unix() <= first {
			continue
		}
		d := trendDay{Day: end.AddDate(0, 0, -1).Format("2006-01-02")}
		for _, g := range groups {
			resolved, n := g["resolved_at"].(int64), g["n"].(int64)
			if g["first_seen"].(int64) >= end.Unix() || resolved != 0 && resolved < end.Unix() {
				continue
			}
			switch g["sev"] {
			case int64(4):
				d.Critical += n
			case int64(3):
				d.High += n
			case int64(2):
				d.Medium += n
			case int64(1):
				d.Low += n
			}
			if g["fixable"] == int64(1) {
				d.Fixable += n
			}
		}
		out = append(out, d)
	}
	return out, nil
}

const smallTrendDays = 30

func (a *App) getTrends(_ http.ResponseWriter, r *http.Request) (any, error) {
	return a.smallTrends(hostSQL(r.URL.Query()), time.Now())
}

// smallTrends has the number of critical and high findings at the end of each day for all targets. It counts like
// targetTrend. A target has no value for the days before its first scan, because zero would look like a safe target.
func (a *App) smallTrends(where string, now time.Time) (map[int64][]int64, error) {
	ends := make([]int64, smallTrendDays)
	for i := range ends {
		ends[i] = time.Date(now.Year(), now.Month(), now.Day()-smallTrendDays+2+i, 0, 0, 0, 0, now.Location()).Unix()
	}
	scanned, err := rows(a.db, `SELECT t.id,COALESCE((SELECT MIN(s.finished_at) FROM scans s WHERE s.target_id=t.id AND s.status='done'),t.last_scan_at) first
		FROM targets t WHERE t.present=1 AND t.last_scan_at>0`+where)
	if err != nil {
		return nil, err
	}
	// All findings from before the first day are one group. This keeps the number of groups small.
	groups, err := rows(a.db, `SELECT f.target_id,MAX(f.first_seen,?1) seen,f.resolved_at,MIN(f.first_seen) first,COUNT(*) n
		FROM findings f JOIN targets t ON t.id=f.target_id WHERE t.present=1 AND t.last_scan_at>0 AND f.sev>=3 AND f.ignore_id=0
		AND (f.resolved_at=0 OR f.resolved_at>=?1)`+where+" GROUP BY 1,2,3", ends[0]-1)
	if err != nil {
		return nil, err
	}
	first, counts := map[int64]int64{}, map[int64][]int64{}
	for _, t := range scanned {
		id := t["id"].(int64)
		first[id], counts[id] = t["first"].(int64), make([]int64, smallTrendDays)
	}
	for _, g := range groups {
		id, seen, resolved := g["target_id"].(int64), g["seen"].(int64), g["resolved_at"].(int64)
		if counts[id] == nil {
			continue // The first scan of the target ended between the two queries.
		}
		first[id] = min(first[id], g["first"].(int64))
		for i, end := range ends {
			if seen < end && (resolved == 0 || resolved >= end) {
				counts[id][i] += g["n"].(int64)
			}
		}
	}
	for id, c := range counts {
		skip := 0
		for skip < len(ends)-1 && ends[skip] <= first[id] {
			skip++
		}
		counts[id] = c[skip:]
	}
	return counts, nil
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
	if err := a.db.QueryRow(`INSERT INTO targets(kind,name,in_use,first_seen,last_seen) VALUES('registry',?,1,?,?)
		ON CONFLICT(host_id,kind,name) DO UPDATE SET last_seen=excluded.last_seen RETURNING id`, ref, t, t).Scan(&id); err != nil {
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
		if _, err := a.db.Exec(`UPDATE targets SET enabled=0,excluded_reason=?,excluded_by=?,excluded_at=?,excluded_until=?
			WHERE id=?`, in.Reason, a.user(r), common.Now(), until, id); err != nil {
			return nil, err
		}
		note(r, "%s: excluded %s. Reason: %s", name, untilText(until), in.Reason)
		if _, err := a.db.Exec(`UPDATE scans SET status='canceled',finished_at=?,error='The target is excluded.'
			WHERE target_id=? AND status='queued'`, common.Now(), id); err != nil {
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
