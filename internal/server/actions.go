package server

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// This file turns findings into work: what to pull, update, replace or delete.

var (
	eolPast = "(t.eol=1 AND NOT " + acceptedOS + ` OR EXISTS(SELECT 1 FROM target_products p
		JOIN lifecycles l ON l.product=p.product AND l.cycle=p.cycle
		WHERE p.target_id=t.id AND l.eol<>'' AND l.eol<=date('now') AND NOT ` + acceptedEOL + "))"
	eolSoon = `EXISTS(SELECT 1 FROM target_products p JOIN lifecycles l ON l.product=p.product AND l.cycle=p.cycle
		WHERE p.target_id=t.id AND l.eol>date('now') AND l.eol<=date('now','+180 days') AND NOT ` + acceptedEOL + ")"
	present = " FROM targets t WHERE t.present=1 AND t.enabled=1 "
)

type imageRow struct {
	id      int64
	host    int64
	name    string
	imageID string
	inUse   bool
	enabled bool
	diffs   []string
}

// layer returns a key for a layer. Two hosts can have the same layer, but each host has its own copy.
func (r *imageRow) layer(d string) string { return strconv.FormatInt(r.host, 10) + " " + d }

func (a *App) imageRows(scope string) ([]imageRow, error) {
	rs, err := a.db.Query(`SELECT t.id,t.host_id,t.name,t.image_id,t.in_use,t.enabled,t.diff_ids FROM targets t
		WHERE t.present=1 AND t.kind='image'` + scope + " ORDER BY t.name")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []imageRow
	for rs.Next() {
		var r imageRow
		var d string
		if err := rs.Scan(&r.id, &r.host, &r.name, &r.imageID, &r.inUse, &r.enabled, &d); err != nil {
			return nil, err
		}
		if d != "" {
			r.diffs = strings.Split(d, ",")
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

// nearestBases finds for each image the image of the same host with the longest equal start of the layer list.
func nearestBases(imgs []imageRow) map[int64]*imageRow {
	byLayers := map[string]*imageRow{}
	for i := range imgs {
		if k := imgs[i].layer(strings.Join(imgs[i].diffs, ",")); len(imgs[i].diffs) > 0 && byLayers[k] == nil {
			byLayers[k] = &imgs[i]
		}
	}
	out := map[int64]*imageRow{}
	for _, im := range imgs {
		for n := len(im.diffs) - 1; n > 0; n-- {
			if b := byLayers[im.layer(strings.Join(im.diffs[:n], ","))]; b != nil {
				out[im.id] = b
				break
			}
		}
	}
	return out
}

func (a *App) getActions(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	scope := viewSQL(q)
	out := map[string]any{}
	var err error
	if out["updates"], err = rows(a.db, `SELECT t.id,t.name,t.host_id,t.running,t.in_use,t.kind,t.exposed,
		COALESCE(c.critical,0) critical,COALESCE(c.high,0) high,COALESCE(c.fixable,0) fixable,t.created FROM targets t
		LEFT JOIN (SELECT f.target_id,`+sevCount+`,COUNT(CASE WHEN f.fixed<>'' THEN 1 END) fixable FROM findings f WHERE 1=1`+open+`GROUP BY 1) c ON c.target_id=t.id
		WHERE t.present=1 AND t.enabled=1 AND t.update_state='available'`+scope+" ORDER BY critical DESC,high DESC"); err != nil {
		return nil, err
	}
	if out["packages"], err = rows(a.db, `SELECT f.pkg,f.eco,COUNT(*) findings,COUNT(CASE WHEN f.sev=4 THEN 1 END) critical,
		COUNT(DISTINCT CASE WHEN `+urgent+` THEN f.rule END) urgent,COUNT(DISTINCT f.target_id) targets,
		GROUP_CONCAT(DISTINCT t.name) names`+
		fromOpen+open+scope+` AND f.class='vuln' AND f.fixed<>'' AND f.sev>=3 GROUP BY f.pkg,f.eco
			ORDER BY urgent DESC,findings DESC LIMIT 100`); err != nil {
		return nil, err
	}
	if out["eol"], err = rows(a.db, `SELECT t.id,t.name,t.host_id,t.kind,t.running,t.in_use,p.name what,p.version,l.eol,l.latest,
		p.cycle,p.eco,`+acceptedEOL+` accepted
		FROM target_products p JOIN targets t ON t.id=p.target_id JOIN lifecycles l ON l.product=p.product AND l.cycle=p.cycle
		WHERE t.present=1 AND t.enabled=1 AND l.eol<>'' AND l.eol<=date('now','+180 days')`+scope+` UNION ALL SELECT t.id,t.name,
			t.host_id,t.kind,t.running,t.in_use,t.os,'','1970-01-01','','','',`+acceptedOS+` accepted`+present+"AND t.eol=1"+scope+` ORDER BY l.eol,
			t.name`); err != nil {
		return nil, err
	}
	if out["upgrades"], err = a.upgradeList(scope, 0); err != nil {
		return nil, err
	}
	if out["stale"], err = rows(a.db, `SELECT t.id,t.name,t.host_id,t.kind,t.running,t.in_use,t.exposed,t.project,t.service,
		t.workdir,t.image_name,t.wanted_image`+present+"AND t.wanted_image<>''"+hostSQL(q)+" ORDER BY t.running DESC,t.name"); err != nil {
		return nil, err
	}
	imgs, err := a.imageRows(hostSQL(q))
	if err != nil {
		return nil, err
	}
	bases := nearestBases(imgs)
	if out["bases"], err = a.baseActions(imgs, bases, q.Get("scope") == "in_use"); err != nil {
		return nil, err
	}
	if out["abandoned"], err = a.abandonedImages(imgs, bases, hostSQL(q), q.Get("scope") == "in_use"); err != nil {
		return nil, err
	}
	out["cleanup"], err = a.cleanup(imgs, bases, q)
	return out, err
}

func (a *App) baseActions(imgs []imageRow, bases map[int64]*imageRow, inUseOnly bool) (any, error) {
	type key struct {
		target int64
		layer  string
	}
	counts := map[key][2]int{}
	rs, err := a.db.Query("SELECT target_id,layer,COUNT(*),COUNT(CASE WHEN sev>=3 THEN 1 END) FROM findings f WHERE layer<>''" + open + "GROUP BY 1,2")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var k key
		var c [2]int
		if err := rs.Scan(&k.target, &k.layer, &c[0], &c[1]); err != nil {
			return nil, err
		}
		counts[k] = c
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	type entry struct {
		ID       int64    `json:"id"`
		Host     int64    `json:"host_id"`
		Name     string   `json:"name"`
		Images   []string `json:"images"`
		Findings int      `json:"findings"`
		High     int      `json:"high"`
	}
	byBase := map[int64]*entry{}
	for _, im := range imgs {
		b := bases[im.id]
		if b == nil || !im.enabled || (inUseOnly && !im.inUse) {
			continue
		}
		e := byBase[b.id]
		if e == nil {
			e = &entry{ID: b.id, Host: b.host, Name: b.name}
			byBase[b.id] = e
		}
		e.Images = append(e.Images, im.name)
		for _, d := range slices.Compact(slices.Sorted(slices.Values(b.diffs))) {
			c := counts[key{im.id, d}]
			e.Findings, e.High = e.Findings+c[0], e.High+c[1]
		}
	}
	out := []*entry{}
	for _, e := range byBase {
		out = append(out, e)
	}
	slices.SortFunc(out, func(x, y *entry) int {
		return cmp.Or(y.High-x.High, y.Findings-x.Findings, strings.Compare(x.Name, y.Name))
	})
	return out, nil
}

// cleanup lists images without a container. A layer only becomes free space
// when no image that stays uses it.
func (a *App) cleanup(imgs []imageRow, bases map[int64]*imageRow, q url.Values) (any, error) {
	size := map[string]int64{}
	rs, err := a.db.Query("SELECT t.host_id,l.diff_id,MAX(l.size) FROM layers l JOIN targets t ON t.id=l.target_id GROUP BY 1,2")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var im imageRow
		var d string
		var n int64
		if err := rs.Scan(&im.host, &d, &n); err != nil {
			return nil, err
		}
		size[im.layer(d)] = n
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	used, owner, shared := map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, im := range imgs {
		for _, d := range im.diffs {
			d = im.layer(d)
			used[d] = used[d] || im.inUse
			if o, ok := owner[d]; ok && o != im.imageID {
				shared[d] = true
			}
			owner[d] = im.imageID
		}
	}
	children := map[int64][]string{}
	for _, im := range imgs {
		if b := bases[im.id]; b != nil {
			children[b.id] = append(children[b.id], im.name)
		}
	}
	items, err := rows(a.db, `SELECT t.id,t.name,t.host_id,t.image_id,t.size,t.created,t.origin,COALESCE(c.critical,0) critical,
		COALESCE(c.high,0) high,COALESCE(c.n,0) findings FROM targets t
		LEFT JOIN (SELECT target_id,COUNT(*) n,COUNT(CASE WHEN sev=4 THEN 1 END) critical,COUNT(CASE WHEN sev=3 THEN 1 END) high
			FROM findings f WHERE 1=1`+open+`GROUP BY 1) c ON c.target_id=t.id
		WHERE t.present=1 AND t.kind='image' AND t.in_use=0`+hostSQL(q)+` ORDER BY t.size DESC`)
	if err != nil {
		return nil, err
	}
	byID := map[int64]imageRow{}
	for _, im := range imgs {
		byID[im.id] = im
	}
	free, counted := int64(0), map[string]bool{}
	for _, it := range items {
		id := it["id"].(int64)
		im := byID[id]
		own, seen := int64(0), map[string]bool{}
		for _, d := range im.diffs {
			d = im.layer(d)
			if !shared[d] && !seen[d] {
				own += size[d]
			}
			seen[d] = true
			if !used[d] && !counted[d] {
				free, counted[d] = free+size[d], true
			}
		}
		it["own"], it["base_for"] = own, children[id]
	}
	dangling, err := rows(a.db, `SELECT t.id host_id,t.dangling n,t.dangling_size size
		FROM (SELECT id,id host_id,name,dangling,dangling_size FROM hosts WHERE state='active' AND dangling>0) t WHERE 1=1`+hostSQL(q)+" ORDER BY t.name")
	if err != nil {
		return nil, err
	}
	volumes, err := a.volumeList(hostSQL(q))
	if err != nil {
		return nil, err
	}
	var local bool
	if err := a.db.QueryRow("SELECT 0 IN" + shownHosts(q)).Scan(&local); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dangling > 0 && local {
		dangling = append([]map[string]any{{"host_id": 0, "n": a.dangling, "size": a.danglingSize}}, dangling...)
	}
	return map[string]any{"items": items, "reclaimable": free, "dangling": dangling, "volumes": volumes}, nil
}

// ---- Compare ----

func (a *App) getCompare(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	side := func(k string) (map[string]any, error) {
		id, err := strconv.ParseInt(q.Get(k), 10, 64)
		if err != nil {
			return nil, bad("Select two targets.")
		}
		return row(a.db, `SELECT t.id,t.name,t.host_id,t.os,t.size,t.created,t.pkg_count,t.last_scan_at,`+eolPast+` eol,
			(SELECT COUNT(*) FROM findings f WHERE f.target_id=t.id AND f.class='vuln'`+open+`) vulns FROM targets t WHERE t.id=?`, id)
	}
	x, err := side("a")
	if err != nil {
		return nil, err
	}
	y, err := side("b")
	if err != nil {
		return nil, err
	}
	// One line for each CVE: the packages differ between distributions, but the CVE is the same.
	only := func(in, notIn any) (map[string]any, error) {
		where := ` FROM findings f JOIN rules r ON r.id=f.rule
			WHERE f.target_id=?1 AND f.class='vuln' AND f.resolved_at=0
			AND f.rule NOT IN(SELECT rule FROM findings WHERE target_id=?2 AND resolved_at=0)`
		c, err := row(a.db, `SELECT COUNT(*) total,COUNT(CASE WHEN sev=4 THEN 1 END) critical,
			COUNT(CASE WHEN sev=3 THEN 1 END) high,COUNT(CASE WHEN sev=2 THEN 1 END) medium,COUNT(CASE WHEN sev=1 THEN 1 END) low,
			COUNT(CASE WHEN sev=0 THEN 1 END) unknown FROM (SELECT MAX(f.sev) sev`+where+" GROUP BY f.rule)", in, notIn)
		if err != nil {
			return nil, err
		}
		c["items"], err = rows(a.db, "SELECT f.rule,MAX(f.sev) sev,r.title,r.kev,r.epss,GROUP_CONCAT(DISTINCT f.pkg) pkgs"+where+` GROUP BY f.rule
			ORDER BY r.kev DESC,sev DESC,r.epss DESC LIMIT 200`, in, notIn)
		return c, err
	}
	onlyA, err := only(x["id"], y["id"])
	if err != nil {
		return nil, err
	}
	onlyB, err := only(y["id"], x["id"])
	if err != nil {
		return nil, err
	}
	both, err := row(a.db, `SELECT COUNT(DISTINCT f.rule) n FROM findings f
		WHERE f.target_id=? AND f.class='vuln' AND f.resolved_at=0
		AND f.rule IN(SELECT rule FROM findings WHERE target_id=? AND resolved_at=0)`, x["id"], y["id"])
	return map[string]any{"a": x, "b": y, "only_a": onlyA, "only_b": onlyB, "both": both}, err
}

// ---- Time to fix ----

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	if n := len(v); n%2 == 0 {
		return (v[n/2-1] + v[n/2]) / 2
	}
	return v[len(v)/2]
}

func (a *App) fixTimes(scope string) (any, error) {
	rs, err := a.db.Query("SELECT f.sev,f.first_seen,f.resolved_at" + fromOpen + `AND f.sev>=3 AND f.ignore_id=0
		AND (f.resolved_at=0 OR f.resolved_at>=unixepoch()-90*86400)` + scope)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	type stat struct {
		Sev        int     `json:"sev"`
		Open       int     `json:"open"`
		Old        int     `json:"old"`
		Resolved   int     `json:"resolved"`
		MedianDays float64 `json:"median_days"`
	}
	stats, days := map[int]*stat{4: {Sev: 4}, 3: {Sev: 3}}, map[int][]float64{}
	t := time.Now().Unix()
	for rs.Next() {
		var sev int
		var first, resolved int64
		if err := rs.Scan(&sev, &first, &resolved); err != nil {
			return nil, err
		}
		s := stats[sev]
		if resolved > 0 {
			s.Resolved++
			days[sev] = append(days[sev], float64(resolved-first)/86400)
			continue
		}
		s.Open++
		if t-first > 30*86400 {
			s.Old++
		}
	}
	for k, s := range stats {
		s.MedianDays = median(days[k])
	}
	return []*stat{stats[4], stats[3]}, rs.Err()
}
