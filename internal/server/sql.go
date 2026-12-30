package server

import (
	"database/sql"
	"fmt"
	"net/url"
)

// This file has the parts of SQL that many queries use. In all of them, f is a finding, t its target and r its rule.

const (
	// urgent: known attacks, or high severity with a high probability of an attack. A distribution sometimes gives a
	// medium severity to a problem with a very high general score. It is urgent too, because attacks are probable.
	// A sign of an attack is urgent if its severity is high.
	// Without a result of the check, "no signs of an attack" is not true.
	unchecked = `(t.kind<>'candidate' AND (t.kind<>'container' OR t.running>0)
		AND (','||t.sources||',' NOT LIKE '%,compromise,%' OR t.kind='host' AND ','||t.sources||',' NOT LIKE '%,system,%'))`
	urgent = "(f.class='compromise' AND f.sev>=3 OR f.class='vuln' AND (r.kev=1 OR ((f.sev>=3 OR f.sev=2 AND r.cvss>=9) AND r.epss>=0.1)))"
	// noSource: the distribution has a fix, but the host cannot get it with an update. See limitFixes.
	// upstream: only the maker of the image can use the fixed version of a program or library.
	upstream = "(f.class='vuln' AND f.fixed<>'' AND f.location<>'' AND t.kind<>'dir')"
	noSource = "(f.status LIKE 'fixed in %')"
	isNew    = "(f.baseline=0 AND f.first_seen>=unixepoch()-7*86400)"
	fromOpen = " FROM findings f JOIN targets t ON t.id=f.target_id JOIN rules r ON r.id=f.rule WHERE t.present=1 AND t.enabled=1 "
	open     = " AND f.resolved_at=0 AND f.ignore_id=0 "
	sevCount = `COUNT(CASE WHEN f.sev=4 THEN 1 END) critical,COUNT(CASE WHEN f.sev=3 THEN 1 END) high,
		COUNT(CASE WHEN f.sev=2 THEN 1 END) medium,COUNT(CASE WHEN f.sev=1 THEN 1 END) low,
		COUNT(CASE WHEN f.sev=0 THEN 1 END) unknown`
)

// hasContent is false if the agent did not send the contents of an image or directory yet.
const hasContent = " AND (t.kind NOT IN('image','dir') OR t.sbom_id=t.image_id)"

func scopeSQL(scope string) string {
	if scope == "in_use" {
		return " AND t.in_use=1"
	}
	return ""
}

func viewSQL(q url.Values) string { return scopeSQL(q.Get("scope")) + hostSQL(q) }

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func onlyTarget(id int64) string {
	if id == 0 {
		return ""
	}
	return fmt.Sprintf(" AND f.target_id=%d ", id)
}

const (
	activeIgnore = "(i.expires_at=0 OR i.expires_at>unixepoch())"
	// An exception for a package never hides an urgent vulnerability. The user must accept that one separately.
	packageIgnorable = "(f.class='vuln' AND NOT " + urgent + ")"
	// A library can have the same name as a package of the system.
	ignoreEco = "(i.eco='' OR i.eco=f.eco OR i.eco='system' AND f.location='')"
)
