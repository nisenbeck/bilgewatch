package server

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bilgewatch/internal/common"
)

// There are three types of exceptions:
//   - rule: one finding, optionally only for one package or file.
//   - no rule: all vulnerabilities of a package, also the ones that nobody knows yet, and the end of its support.
//   - osEOL: the end of support of an operating system.
const osEOL = "os-eol"

// ignoreVersion compares the start of a version: 7.4 agrees with 7.4.33, but not with 7.40. Packages can have an
// epoch before the version. A finding with two versions of a package is only in an exception without a version.
func ignoreVersion(col string) string {
	v := "ltrim(substr(" + col + ",instr(" + col + ",':')+1),'v')"
	return "(i.version='' OR instr(" + col + ",',')=0 AND (" + v + "=i.version OR substr(" + v + ",1,length(i.version)+1)=i.version||'.'))"
}

// These are for the queries with the end of support. One of them replaces the name of the table t by i, see issues.
// Thus the exceptions have a different name here.
var (
	acceptedOS  = "EXISTS(SELECT 1 FROM ignores g WHERE g.rule='" + osEOL + "' AND (g.target_id IS NULL OR g.target_id=t.id) AND " + forG(activeIgnore) + ")"
	acceptedEOL = `EXISTS(SELECT 1 FROM ignores g
		WHERE g.rule='' AND g.pkg=p.name AND (g.target_id IS NULL OR g.target_id=p.target_id)
		AND (g.eco='' OR p.eco='' OR g.eco=p.eco) AND ` + forG(ignoreVersion("p.version")) + " AND " + forG(activeIgnore) + ")"
)

func forG(sql string) string { return strings.ReplaceAll(sql, "i.", "g.") }

// ignoreText describes a row of the table ignores.
const ignoreText = "CASE rule WHEN '' THEN 'All vulnerabilities of '||trim(pkg||' '||version) WHEN '" + osEOL + "' THEN 'End of support of the system' ELSE trim(rule||' '||pkg) END||' for '||COALESCE((" + fullName + ` WHERE t.id=target_id),
	'all targets')||'. Reason: '||reason`

const (
	maxBatch    = 2000
	maxPackages = 500
)

var seriesVersion = regexp.MustCompile(`^\d+(\.\d+){0,3}$`)

func (a *App) getIgnores(http.ResponseWriter, *http.Request) (any, error) {
	return rows(a.db, `SELECT i.*,t.name target,t.host_id,t.kind,r.title,
		(SELECT COUNT(*) FROM findings f JOIN targets x ON x.id=f.target_id
		WHERE f.ignore_id=i.id AND f.resolved_at=0 AND x.present=1) findings
		FROM ignores i LEFT JOIN targets t ON t.id=i.target_id LEFT JOIN rules r ON r.id=i.rule ORDER BY i.id DESC`)
}

// previewIgnore tells how many open findings an exception for a package accepts, before the user adds it.
func (a *App) previewIgnore(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	return row(a.db, "SELECT COUNT(CASE WHEN "+packageIgnorable+" THEN 1 END) findings,COUNT(CASE WHEN "+urgent+` THEN 1 END) urgent,
		COUNT(DISTINCT f.target_id) targets`+
		strings.Replace(fromOpen, " WHERE ", " JOIN (SELECT ? pkg,? eco,? version,? target_id) i WHERE ", 1)+open+
		"AND f.class='vuln' AND i.pkg=f.pkg AND (i.target_id IN('','0') OR i.target_id=f.target_id||'') AND "+ignoreEco+" AND "+ignoreVersion("f.installed"),
		q.Get("pkg"), q.Get("eco"), q.Get("version"), q.Get("target"))
}

type ignoreForm struct {
	Rule    string `json:"rule"`
	Pkg     string `json:"pkg"`
	Eco     string `json:"eco"`
	Version string `json:"version"`
	Target  int64  `json:"target"`
	Reason  string `json:"reason"`
	Days    int64  `json:"days"`
	// The exceptions are for all open findings of this filter. Number is what the user saw.
	Filter string `json:"filter"`
	Number int64  `json:"number"`
	Urgent bool   `json:"urgent"`
}

func (a *App) addIgnore(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in ignoreForm
	if err := body(r, &in); err != nil {
		return nil, err
	}
	exp, err := endDate(&in.Reason, in.Days)
	if err != nil {
		return nil, err
	}
	if in.Filter != "" {
		return a.ignoreFilter(r, in, exp)
	}
	what := strings.TrimSpace(in.Rule + " " + in.Pkg)
	switch {
	case in.Target < 0:
		return nil, bad("The target is not valid.")
	case in.Rule == osEOL && (in.Days < 1 || in.Days > 366):
		return nil, bad("An exception for the end of support needs an end date in a maximum of one year.")
	case in.Rule == osEOL:
		what, in.Pkg = "End of support of the system", ""
	case in.Rule != "":
	case in.Pkg == "":
		return nil, bad("An exception needs a finding or a package.")
	case in.Days < 1 || in.Days > 366:
		return nil, bad("An exception for a package needs an end date in a maximum of one year.")
	case in.Version != "" && !seriesVersion.MatchString(in.Version):
		return nil, bad("The version is not valid.")
	default:
		what = "All vulnerabilities of " + strings.TrimSpace(in.Pkg+" "+in.Version)
	}
	if in.Rule != "" {
		in.Eco, in.Version = "", ""
	}
	var tid any
	where := "all targets"
	if in.Target > 0 {
		tid = in.Target
		if where, err = a.targetName(in.Target); err != nil {
			return nil, err
		}
	}
	if in.Rule == "" {
		// Each scan compares all of these exceptions with the findings of their package.
		var same, all int
		if err := a.db.QueryRow(`SELECT COUNT(CASE WHEN pkg=? AND eco=? AND version=? AND COALESCE(target_id,0)=? THEN 1 END),
			COUNT(*) FROM ignores WHERE rule='' AND (expires_at=0 OR expires_at>unixepoch())`,
			in.Pkg, in.Eco, in.Version, in.Target).Scan(&same, &all); err != nil {
			return nil, err
		}
		if same > 0 {
			return nil, common.Fail(409, "This exception exists. To change it, delete it first.")
		}
		if all >= maxPackages {
			return nil, bad("Bilgewatch can have a maximum of %d exceptions for packages.", maxPackages)
		}
	}
	if _, err := a.db.Exec(`INSERT INTO ignores(rule,pkg,eco,version,target_id,reason,created_by,created_at,expires_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, in.Rule, in.Pkg, in.Eco, in.Version, tid, in.Reason, a.user(r), common.Now(), exp); err != nil {
		return nil, err
	}
	note(r, "%s for %s, %s. Reason: %s", what, where, untilText(exp), in.Reason)
	if err := applyIgnores(a.db, 0); err != nil {
		return nil, err
	}
	return okay, a.snapshot()
}

// endBatches writes one entry for each form. A long list of entries would hide the other ones in the audit log.
func (a *App) endBatches(now int64) error {
	bs, err := rows(a.db, "SELECT batch,reason,COUNT(*) n FROM ignores WHERE batch>0 AND expires_at>0 AND expires_at<? GROUP BY batch", now)
	if err != nil {
		return err
	}
	for _, b := range bs {
		if _, err := a.db.Exec("DELETE FROM ignores WHERE batch=?", b["batch"]); err != nil {
			return err
		}
		if err := a.audit(byItself, "Exception ended", fmt.Sprintf("%d exceptions that were added together. Reason: %s", b["n"], b["reason"])); err != nil {
			return err
		}
	}
	return nil
}

// ignoreFilter adds one exception for each open finding of a filter. New findings stay open.
func (a *App) ignoreFilter(r *http.Request, in ignoreForm, exp int64) (any, error) {
	q, err := url.ParseQuery(strings.TrimPrefix(in.Filter, "?"))
	if err != nil {
		return nil, bad("The filter is not valid.")
	}
	if s := q.Get("state"); s == "resolved" || s == "ignored" || s == "came" {
		return nil, bad("Only open findings can get an exception.")
	}
	w, args, err := filter(q)
	if err != nil {
		return nil, err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var n int64
	if err := tx.QueryRow("SELECT COUNT(*)"+fromFor(q)+w, args...).Scan(&n); err != nil {
		return nil, err
	}
	// The IDs already tell what the user saw. A selected finding can be resolved or accepted in the meantime.
	selected := q.Get("id") != ""
	if !selected && n != in.Number {
		return nil, common.Fail(409, "The list of findings changed. Look at it again.")
	}
	if !in.Urgent {
		// Some signs of an attack have a medium severity, so they are not urgent.
		w += " AND f.class<>'compromise' AND NOT " + urgent
	}
	var batch int64
	if err := tx.QueryRow("SELECT COALESCE(MAX(id),0)+1 FROM ignores").Scan(&batch); err != nil {
		return nil, err
	}
	res, err := tx.Exec(`INSERT INTO ignores(rule,pkg,eco,location,target_id,batch,urgent,reason,created_by,created_at,expires_at)
		SELECT f.rule,f.pkg,f.eco,f.location,f.target_id,?,?,?,?,?,?`+fromFor(q)+w,
		append([]any{batch, common.BoolInt(in.Urgent), in.Reason, a.user(r), common.Now(), exp}, args...)...)
	if err != nil {
		return nil, err
	}
	added, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if added == 0 {
		return nil, bad("No finding agrees with the selection.")
	}
	if added > maxBatch {
		return nil, bad("One form can add a maximum of %d exceptions. Use a filter, or add an exception for a package.", maxBatch)
	}
	what := ""
	if selected { // The IDs would tell nothing to a person who reads the audit log.
		names, err := rows(tx, "SELECT trim(rule||' '||pkg)||' for '||("+fullName+" WHERE t.id=target_id) x FROM ignores WHERE batch=? ORDER BY id LIMIT 50", batch)
		if err != nil {
			return nil, err
		}
		for _, x := range names {
			what += fmt.Sprintf("%.300s, ", x["x"])
		}
		if more := added - int64(len(names)); more > 0 {
			what += fmt.Sprintf("and %d more, ", more)
		}
	}
	if err := applyIgnores(tx, 0); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	for _, k := range []string{"group", "page", "sort", "dir"} {
		q.Del(k)
	}
	if selected {
		note(r, "%d selected findings: %s%s. Reason: %s", added, what, untilText(exp), in.Reason)
	} else {
		note(r, "%d findings of the filter %.500q, %s. Reason: %s", added, q.Encode(), untilText(exp), in.Reason)
	}
	return map[string]any{"added": added, "open": n - added}, a.snapshot()
}

// deleteIgnore removes one exception. With batch=1, it removes all exceptions of the same form.
func (a *App) deleteIgnore(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	if r.URL.Query().Get("batch") == "1" {
		var reason, by string
		a.db.QueryRow("SELECT reason,created_by FROM ignores WHERE batch=? AND batch>0", id).Scan(&reason, &by) // Without a row, the next step gives the error.
		res, err := a.db.Exec("DELETE FROM ignores WHERE batch=? AND batch>0", id)
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, common.Fail(404, "The exceptions do not exist anymore.")
		}
		note(r, "%d exceptions that %s added together. Reason: %s", n, by, reason)
	} else {
		i, err := row(a.db, "DELETE FROM ignores WHERE id=? RETURNING "+ignoreText+" detail", id)
		if err != nil {
			return nil, err
		}
		note(r, "%s", i["detail"])
	}
	if err := applyIgnores(a.db, 0); err != nil {
		return nil, err
	}
	return okay, a.snapshot()
}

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
const fullName = `SELECT t.name||CASE WHEN t.kind<>'host' AND h.id>0 THEN ' on '||h.name ELSE '' END FROM targets t
	LEFT JOIN hosts h ON h.id=t.host_id`

func (a *App) targetName(id int64) (name string, err error) {
	err = a.db.QueryRow(fullName+" WHERE t.id=?", id).Scan(&name)
	return name, err
}

func (a *App) getExclusions(http.ResponseWriter, *http.Request) (any, error) {
	return rows(a.db, `SELECT id,kind,name,host_id,excluded_reason,excluded_by,excluded_at,excluded_until FROM targets
		WHERE enabled=0 AND present=1 ORDER BY name`)
}

// applyIgnores connects the findings with their exceptions. After a scan, target limits this to its findings, because
// the work for all findings of many hosts needs more time than the scan. 0 is all findings.
// An exception for a finding is more exact than one for a package, so it is first.
func applyIgnores(x execer, target int64) error {
	_, err := x.Exec(`UPDATE findings SET ignore_id=n.v FROM (SELECT f.id fid, COALESCE((SELECT i.id FROM ignores i WHERE i.rule=f.rule
		AND (i.batch=0 AND (i.pkg='' OR i.pkg=f.pkg) OR i.batch>0 AND i.pkg=f.pkg AND i.eco=f.eco AND i.location=f.location)
			AND (i.urgent=1 OR NOT ` + urgent + `) AND (i.target_id IS NULL OR i.target_id=f.target_id) AND ` + activeIgnore + ` LIMIT 1),
		CASE WHEN ` + packageIgnorable + ` THEN (SELECT i.id FROM ignores i
			WHERE i.rule='' AND i.pkg=f.pkg AND (i.target_id IS NULL OR i.target_id=f.target_id)
			AND ` + ignoreEco + ` AND ` + ignoreVersion("f.installed") + ` AND ` + activeIgnore + ` LIMIT 1) END,0) v
		FROM findings f JOIN rules r ON r.id=f.rule
			WHERE (f.ignore_id<>0 OR f.rule IN(SELECT rule FROM ignores) OR f.pkg IN(SELECT pkg FROM ignores WHERE rule=''))` + onlyTarget(target) + `) n
		WHERE findings.id=n.fid AND findings.ignore_id<>n.v`)
	if err != nil {
		return err
	}
	return noteUrgent(x, target)
}
