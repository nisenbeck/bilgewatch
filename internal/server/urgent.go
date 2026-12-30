package server

import (
	"fmt"

	"bilgewatch/internal/common"
)

// urgentTable has the time when a finding became urgent. This can be long after its first scan, for example if
// CISA adds the CVE to the list of known attacks later, or if an exception ends.
const urgentTable = ";CREATE TABLE IF NOT EXISTS urgent_since(finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE, at INTEGER NOT NULL)"

const (
	urgentAt = "COALESCE((SELECT u.at FROM urgent_since u WHERE u.finding_id=f.id),f.first_seen)"
	// newlyUrgent: the finding is not new, but it became urgent in the last seven days.
	newlyUrgent = "(EXISTS(SELECT 1 FROM urgent_since u WHERE u.finding_id=f.id AND u.at>=unixepoch()-7*86400 AND u.at>f.first_seen+86400))"
)

// noteUrgent must run after each change of the findings, the exceptions or the threat data.
func noteUrgent(x execer, target int64) error {
	list := " FROM findings f JOIN rules r ON r.id=f.rule WHERE " + urgent + open + onlyTarget(target)
	known := ""
	if target != 0 {
		known = fmt.Sprintf(" AND finding_id IN(SELECT id FROM findings WHERE target_id=%d)", target)
	}
	if _, err := x.Exec("DELETE FROM urgent_since WHERE finding_id NOT IN(SELECT f.id" + list + ")" + known); err != nil {
		return err
	}
	// Nobody knows the time for the findings from before the first run, so they get the time of their first scan.
	if _, err := x.Exec(`INSERT OR IGNORE INTO urgent_since SELECT f.id,CASE
		WHEN EXISTS(SELECT 1 FROM settings WHERE key='urgent_since') THEN ? ELSE f.first_seen END`+list, common.Now()); err != nil {
		return err
	}
	if target != 0 { // The first run is only complete after all findings.
		return nil
	}
	_, err := x.Exec("INSERT OR IGNORE INTO settings VALUES('urgent_since','1')")
	return err
}
