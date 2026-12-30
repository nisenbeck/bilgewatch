package server

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/scan"
)

// save writes one scan result and calculates which findings are new and which are resolved.
func (a *App) save(scanID int64, t target, rep *scan.Report, n Normalized, on, off []string) error {
	ts := common.Now()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// The first result of each scanner is the baseline. Its findings are not "new".
	var sources string
	if err := tx.QueryRow("SELECT sources FROM targets WHERE id=?", t.ID).Scan(&sources); err != nil {
		return err
	}
	for _, x := range off {
		q := "DELETE FROM findings WHERE target_id=? AND class=?"
		if x == "runtime" {
			q = "DELETE FROM findings WHERE target_id=? AND class='vuln' AND eco='" + ecoBinary + "' AND ?<>''"
		}
		if _, err := tx.Exec(q, t.ID, x); err != nil {
			return err
		}
	}

	ruleSt, err := tx.Prepare(`INSERT INTO rules(id,class,title,description,resolution,url,refs,cwe,cvss,published,kev,epss)
		VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,EXISTS(SELECT 1 FROM kev WHERE cve=?1),COALESCE((SELECT score FROM epss WHERE cve=?1),0))
		ON CONFLICT(id) DO UPDATE SET title=excluded.title,description=excluded.description,resolution=excluded.resolution,url=excluded.url,
		refs=excluded.refs,cwe=excluded.cwe,cvss=excluded.cvss,published=excluded.published`)
	if err != nil {
		return err
	}
	weakSt, err := tx.Prepare(`INSERT INTO rules(id,class,title,description,resolution,url,refs,cwe,cvss,published,kev,epss)
		VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,EXISTS(SELECT 1 FROM kev WHERE cve=?1),COALESCE((SELECT score FROM epss WHERE cve=?1),0))
			ON CONFLICT(id) DO NOTHING`)
	if err != nil {
		return err
	}
	vectorSt, err := tx.Prepare("INSERT INTO vectors(rule,vector) VALUES(?1,?2) ON CONFLICT DO UPDATE SET vector=?2 WHERE NOT ?3")
	if err != nil {
		return err
	}
	for _, r := range n.Rules {
		ruleSt := ruleSt
		if r.Weak {
			ruleSt = weakSt
		}
		refs, _ := json.Marshal(append([]string{}, r.Refs...))
		if _, err := ruleSt.Exec(r.ID, r.Class, r.Title, r.Description, r.Resolution, r.URL, string(refs), r.CWE, r.CVSS, r.Published); err != nil {
			return err
		}
		if r.Vector != "" {
			if _, err := vectorSt.Exec(r.ID, r.Vector, r.Weak); err != nil {
				return err
			}
		}
	}

	type old struct {
		id, resolved int64
		f            Finding
	}
	existing := map[string]old{}
	rs, err := tx.Query("SELECT id,fp,resolved_at,class,eco,rule,pkg,location,CASE WHEN class='hardening' THEN message ELSE '' END FROM findings WHERE target_id=?", t.ID)
	if err != nil {
		return err
	}
	for rs.Next() {
		var o old
		var fp string
		if err := rs.Scan(&o.id, &fp, &o.resolved, &o.f.Class, &o.f.Eco, &o.f.Rule, &o.f.Pkg, &o.f.Location, &o.f.Message); err != nil {
			rs.Close()
			return err
		}
		if slices.Contains(on, source(o.f.Class, o.f.Eco, o.f.Rule)) {
			existing[fp] = o
		}
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return err
	}

	ins, err := tx.Prepare(`INSERT INTO findings(target_id,fp,class,rule,pkg,eco,installed,fixed,status,sev,location,message,
		layer,first_seen,last_seen,baseline)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	// A resolved finding that comes back is a new finding.
	upd, err := tx.Prepare(`UPDATE findings SET installed=?,fixed=?,status=?,sev=?,message=?,layer=?,last_seen=?,
		first_seen=CASE WHEN resolved_at>0 THEN ? ELSE first_seen END,baseline=CASE WHEN resolved_at>0 THEN 0 ELSE baseline END,
			resolved_at=0 WHERE id=?`)
	if err != nil {
		return err
	}
	var sev [5]int
	added, resolved := 0, 0
	for _, f := range n.Findings {
		sev[f.Sev]++
		if o, ok := existing[f.FP]; ok {
			if o.resolved > 0 {
				added++
			}
			delete(existing, f.FP)
			if _, err := upd.Exec(f.Installed, f.Fixed, f.Status, f.Sev, f.Message, f.Layer, ts, ts, o.id); err != nil {
				return err
			}
			continue
		}
		baseline := f.Class != "compromise" && !csvHas(sources, source(f.Class, f.Eco, f.Rule))
		if !baseline {
			added++
		}
		if _, err := ins.Exec(t.ID, f.FP, f.Class, f.Rule, f.Pkg, f.Eco, f.Installed, f.Fixed, f.Status, f.Sev, f.Location, f.Message, f.Layer, ts, ts, baseline); err != nil {
			return err
		}
	}
	for _, o := range existing {
		if o.resolved == 0 && (n.keep == nil || !n.keep(o.f)) {
			resolved++
			if _, err := tx.Exec("UPDATE findings SET resolved_at=? WHERE id=?", ts, o.id); err != nil {
				return err
			}
		}
	}

	if _, err := tx.Exec("DELETE FROM packages WHERE target_id=? AND (eco<>? OR ?)", t.ID, ecoBinary, slices.Contains(on, "runtime") || slices.Contains(off, "runtime")); err != nil {
		return err
	}
	pk, err := tx.Prepare("INSERT INTO packages VALUES(?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	for _, p := range n.Packages {
		if _, err := pk.Exec(t.ID, p.Name, p.Version, p.Eco, p.Location, p.Licenses, p.Layer, p.Src); err != nil {
			return err
		}
	}
	if err := refreshProducts(tx, t.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM layers WHERE target_id=?", t.ID); err != nil {
		return err
	}
	for i, l := range layersOf(rep.Metadata) {
		if _, err := tx.Exec("INSERT INTO layers VALUES(?,?,?,?,?,?)", t.ID, i, l.DiffID, l.Size, l.Command, l.Created); err != nil {
			return err
		}
	}

	m := rep.Metadata
	osName := strings.TrimSpace(m.OS.Family + " " + m.OS.Name)
	if m.OS.Family == "none" {
		osName = ""
	}
	known := slices.DeleteFunc(strings.Split(sources, ","), func(x string) bool { return x == "" || slices.Contains(off, x) || slices.Contains(on, x) })
	if _, err := tx.Exec(`UPDATE targets SET sources=?,warning=?,last_scan_at=?,last_error='',scanned_image_id=?,os=?,eol=?,
		diff_ids=?,pkg_count=?,note=? WHERE id=?`,
		strings.Join(slices.DeleteFunc(append(known, on...), func(x string) bool { return slices.Contains(n.Missing, x) }), ","), n.Warning, ts, t.ImageID, osName, m.OS.EOSL, strings.Join(m.DiffIDs, ","), len(n.Packages), n.Note, t.ID); err != nil {
		return err
	}
	if isRemote(t.Kind) {
		var created int64
		if c, err := time.Parse(time.RFC3339, m.ImageConfig.Created); err == nil && c.Year() > 1980 {
			created = c.Unix()
		}
		if _, err := tx.Exec("UPDATE targets SET size=?,created=?,image_id=? WHERE id=?", m.Size, created, m.ImageID, t.ID); err != nil {
			return err
		}
	}
	if err := applyIgnores(tx, t.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE scans SET status='done',finished_at=?,critical=?,high=?,medium=?,low=?,new=?,resolved=? WHERE id=?`,
		common.Now(), sev[4], sev[3], sev[2], sev[1], added, resolved, scanID); err != nil {
		return err
	}
	return tx.Commit()
}

type layerInfo struct {
	DiffID, Command, Created string
	Size                     int64
}

// layersOf connects each file system layer with its build instruction.
func layersOf(m scan.Metadata) []layerInfo {
	size := map[string]int64{}
	for _, l := range m.Layers {
		size[l.DiffID] = l.Size
	}
	var out []layerInfo
	for _, d := range m.DiffIDs {
		out = append(out, layerInfo{DiffID: d, Size: size[d]})
	}
	i := 0
	for _, h := range m.ImageConfig.History {
		if h.Empty {
			continue
		}
		if i >= len(out) {
			break
		}
		out[i].Command, out[i].Created = scan.HideSecrets(h.CreatedBy), h.Created
		i++
	}
	if i != len(out) { // The history is incomplete. A wrong instruction is worse than none.
		for j := range out {
			out[j].Command, out[j].Created = "", ""
		}
	}
	return out
}
