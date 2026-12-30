package server

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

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
	case "came": // Also the findings that are resolved now. Only useful together with a day.
	default:
		return "", nil, bad("invalid state")
	}
	if s := q.Get("day"); s != "" { // The changes of one day in a chart
		d, err := time.ParseInLocation("2006-01-02", s, time.Local)
		if err != nil {
			return "", nil, bad("invalid day")
		}
		field := "f.first_seen"
		if q.Get("state") == "resolved" {
			field = "f.resolved_at"
		}
		if q.Get("state") != "ignored" { // The chart does not count accepted findings.
			w += " AND f.ignore_id=0"
		}
		w += " AND " + field + ">=? AND " + field + "<?"
		args = append(args, d.Unix(), d.AddDate(0, 0, 1).Unix())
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
	if s := q.Get("id"); s != "" { // The findings that the user selected in a list
		l := strings.Split(s, ",")
		if len(l) > maxSelected {
			return "", nil, bad("Select a maximum of %d findings.", maxSelected)
		}
		for i, x := range l {
			n, err := strconv.ParseInt(x, 10, 64)
			if err != nil {
				return "", nil, bad("invalid finding")
			}
			l[i] = strconv.FormatInt(n, 10)
		}
		w += " AND f.id IN(" + strings.Join(l, ",") + ")"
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
		l := strings.Split(s, ",")
		if len(l) > 20 {
			return "", nil, bad("too many rules")
		}
		w += " AND f.rule IN(?" + strings.Repeat(",?", len(l)-1) + ")"
		for _, x := range l {
			args = append(args, x)
		}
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

const (
	pageSize    = 50
	maxSelected = 500
)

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
		out["items"], err = rows(a.db, `SELECT f.rule,f.class,MAX(f.sev) sev,MAX(r.title) title,MAX(r.kev) kev,MAX(r.epss) epss,
			MAX(r.cvss) cvss,COUNT(DISTINCT f.target_id) targets,
			COUNT(*) findings,MAX((f.fixed<>'')*(1+(f.location='' OR t.kind='dir'))) fixable,
				COUNT(DISTINCT CASE WHEN f.fixed<>'' AND (f.location='' OR t.kind='dir') THEN f.target_id END) fix_targets,MAX(`+noSource+`) no_source,GROUP_CONCAT(DISTINCT f.pkg) pkgs,MAX(f.first_seen) first_seen,MAX(`+isNew+`) is_new`+from+w+` GROUP BY f.rule
				ORDER BY `+order+",f.rule"+limit, args...)
		return out, err
	}
	if out["total"], err = row(a.db, "SELECT COUNT(*) n"+from+w, args...); err != nil {
		return nil, err
	}
	out["items"], err = rows(a.db, `SELECT f.id,f.rule,f.class,f.sev,f.pkg,f.eco,f.installed,f.fixed,f.status,f.location,
		f.message,f.first_seen,f.resolved_at,r.title,r.kev,r.epss,r.cvss,(f.fixed<>'')*(1+(f.location='')) fixable,`+noSource+` no_source,t.id target_id,t.name target,t.host_id,t.kind,1 targets,`+isNew+` is_new`+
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
	rs, err := a.db.Query(`SELECT t.kind,t.name,t.running>0,f.class,f.rule,CASE f.sev WHEN 4 THEN 'CRITICAL' WHEN 3 THEN 'HIGH'
		WHEN 2 THEN 'MEDIUM' WHEN 1 THEN 'LOW' ELSE 'UNKNOWN' END,
		f.pkg,f.installed,f.fixed,f.location,r.title,r.cvss,r.epss,r.kev,date(f.first_seen,'unixepoch'),
			COALESCE((SELECT h.name FROM hosts h WHERE h.id=t.host_id),?),f.status`+fromFor(r.URL.Query())+where+` ORDER BY f.sev DESC,
			t.name`, append([]any{a.cfg.HostLabel}, args...)...)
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
	v, err := row(a.db, `SELECT r.*,COALESCE((SELECT vector FROM vectors WHERE rule=r.id),'') vector,k.added kev_added,
		k.ransomware kev_ransomware,k.action kev_action FROM rules r LEFT JOIN kev k ON k.cve=r.id WHERE r.id=?`, id)
	if err != nil {
		return nil, err
	}
	v["refs"] = json.RawMessage(v["refs"].(string))
	v["findings"], err = rows(a.db, `SELECT f.id,f.pkg,f.eco,f.installed,f.fixed,f.status,f.sev,f.location,f.message,f.first_seen,
		f.ignore_id,(SELECT u.at FROM urgent_since u WHERE u.finding_id=f.id) urgent_at,t.id target_id,t.name target,t.host_id,
		t.kind,t.running,t.in_use,t.exposed,t.os,t.image_name,t.containers,t.project,t.service,t.workdir,t.origin,t.update_state,
		l.idx layer_idx,l.command layer_command
		FROM findings f JOIN targets t ON t.id=f.target_id LEFT JOIN layers l ON l.target_id=t.id AND l.diff_id=f.layer AND f.layer<>''
			WHERE f.rule=? AND f.resolved_at=0 AND t.present=1 AND t.enabled=1
		GROUP BY f.id ORDER BY t.exposed DESC,t.host_id>0,t.running DESC,t.in_use DESC,t.name LIMIT 500`, id)
	if err != nil {
		return nil, err
	}
	if err := a.addPorts(v["findings"].([]map[string]any)); err != nil {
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
	items, err := rows(a.db, `SELECT p.name,p.version,p.eco,p.location,p.licenses,t.id target_id,t.name target,t.host_id,t.kind,
		t.running,(SELECT idx FROM layers l WHERE l.target_id=t.id AND l.diff_id=p.layer LIMIT 1) layer_idx,`+
		`COALESCE((SELECT f.pkg FROM findings f
			WHERE f.target_id=t.id AND f.class='vuln' AND f.eco=p.eco AND f.pkg IN(p.src,p.name)`+open+"LIMIT 1),'') risk,"+
		`(SELECT COUNT(*) FROM findings f
			WHERE f.target_id=t.id AND f.class='vuln' AND f.eco=p.eco AND f.pkg=COALESCE(NULLIF(p.src,''),p.name)`+open+") findings"+
		from+fmt.Sprintf(" ORDER BY "+order+",p.rowid LIMIT %d OFFSET %d", pageSize, max(0, page)*pageSize), args...)
	return map[string]any{"total": total, "items": items, "page_size": pageSize}, err
}
