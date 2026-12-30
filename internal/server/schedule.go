package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/common"
)

// nextRun calculates the next full rescan. Zero means that the schedule is off.
func nextRun(last time.Time, hours int, clock string) time.Time {
	if hours <= 0 {
		return time.Time{}
	}
	if hours < 24 {
		return last.Add(time.Duration(hours) * time.Hour)
	}
	c, err := time.Parse("15:04", clock)
	if err != nil {
		c = time.Date(0, 1, 1, 3, 0, 0, 0, time.UTC)
	}
	at := func(days int) time.Time {
		return time.Date(last.Year(), last.Month(), last.Day()+days, c.Hour(), c.Minute(), 0, 0, last.Location())
	}
	// The next clock time after the last run starts the interval.
	first := at(0)
	if !first.After(last) {
		first = at(1)
	}
	return first.AddDate(0, 0, hours/24-1)
}

func (a *App) nextFullRun() time.Time {
	last, _ := strconv.ParseInt(a.setting("last_full_run"), 10, 64)
	if last == 0 {
		return time.Time{}
	}
	h, _ := strconv.Atoi(a.setting("rescan_hours"))
	return nextRun(time.Unix(last, 0), h, a.setting("rescan_time"))
}

// engine changes when a new version of this program finds more. All targets then get a new scan.
const engine = "6"

func (a *App) scheduler(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for i := 0; ; i++ {
		if err := a.endExclusions(); err != nil {
			log.Printf("exclusions: %v", err)
		}
		go a.checkRegistries(ctx)
		if a.setting("last_full_run") == "0" {
			a.setSetting("engine", engine)
			// The first start scans all targets. It counts as a full run.
			if _, err := a.queueAll("first start", ""); err != nil {
				log.Printf("first scan: %v", err)
			}
		} else if a.setting("engine") != engine {
			reason := "new version"
			if a.setting("engine") == "restore" {
				reason = "backup restored"
			}
			a.setSetting("engine", engine)
			if _, err := a.queueAll(reason, ""); err != nil {
				log.Printf("scan after update: %v", err)
			}
		} else {
			if a.setting("auto_scan") == "1" {
				if err := a.queueNew(); err != nil {
					log.Printf("queue: %v", err)
				}
			}
			if next := a.nextFullRun(); !next.IsZero() && time.Now().After(next) {
				if n, err := a.queueAll("schedule", ""); err != nil {
					log.Printf("schedule: %v", err)
				} else {
					log.Printf("scheduled rescan: %d targets", n)
				}
			}
		}
		if i%60 == 0 {
			if err := a.housekeeping(); err != nil {
				log.Printf("housekeeping: %v", err)
			}
			a.dailyBackup()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// lostHost is true for a server that does not send its packages anymore. Its target must stay with the findings, or an
// attacker could delete the traces and the warning.
const lostHost = "(kind='host' AND NOT EXISTS(SELECT 1 FROM targets p WHERE p.kind='host' AND p.host_id=targets.host_id AND p.present=1))"

func (a *App) housekeeping() error {
	t := common.Now()
	const day = 86400
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{"DELETE FROM findings WHERE resolved_at>0 AND resolved_at<?", t - 90*day},
		{"DELETE FROM scans WHERE status NOT IN('queued','running') AND queued_at<?", t - 180*day},
		{"DELETE FROM targets WHERE present=0 AND kind<>'registry' AND NOT " + lostHost + " AND last_seen<?", t - 30*day},
		{"DELETE FROM targets WHERE present=0 AND (kind='container' OR host_id>0) AND NOT " + lostHost + " AND last_seen<?", t - 7*day},
		{"DELETE FROM host_codes WHERE until<?", t},
		{"DELETE FROM rules WHERE id NOT IN(SELECT rule FROM findings) AND id NOT IN(SELECT rule FROM ignores) AND ?>0", t},
		{"DELETE FROM audit WHERE at<?", t - auditDays*day},
	} {
		if _, err := a.db.Exec(q.sql, q.arg); err != nil {
			return err
		}
	}
	if _, err := a.automatic("Exception ended", "DELETE FROM ignores WHERE batch=0 AND expires_at>0 AND expires_at<? RETURNING "+ignoreText+" detail", t); err != nil {
		return err
	}
	if err := a.endBatches(t); err != nil {
		return err
	}
	sboms, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "sbom", "*.json"))
	for _, f := range sboms {
		var x int
		// See programFile. The name is "<image>" or "remote-<target>-<image>".
		image, id := strings.TrimSuffix(filepath.Base(f), ".json"), ""
		if p := strings.Split(image, "-"); len(p) == 3 {
			id, image = p[1], p[2]
		}
		if errors.Is(a.db.QueryRow(`SELECT 1 FROM targets WHERE image_id='sha256:'||?1
			AND (?2='' AND kind NOT IN('registry','candidate') OR id=CAST(?2 AS INTEGER)) LIMIT 1`, image, id).Scan(&x), sql.ErrNoRows) {
			os.Remove(f)
		}
	}
	files, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "reports", "*.json.gz"))
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".json.gz")
		var x int
		if errors.Is(a.db.QueryRow("SELECT 1 FROM targets WHERE id=?", id).Scan(&x), sql.ErrNoRows) {
			os.Remove(f)
		}
	}
	copies, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "*.db.schema-*"))
	for _, f := range copies {
		if st, err := os.Stat(f); err == nil && time.Since(st.ModTime()) > 30*day*time.Second {
			os.Remove(f) // The copy also has old password hashes, so it does not stay forever.
		}
	}
	if err := applyIgnores(a.db, 0); err != nil {
		return err
	}
	return a.snapshot()
}

func (a *App) snapshot() error {
	_, err := a.db.Exec(`INSERT INTO snapshots(day,scope,critical,high,medium,low,fixable)
		SELECT ?,s.scope,COUNT(CASE WHEN f.sev=4 THEN 1 END),COUNT(CASE WHEN f.sev=3 THEN 1 END),COUNT(CASE WHEN f.sev=2 THEN 1 END),
			COUNT(CASE WHEN f.sev=1 THEN 1 END),COUNT(CASE WHEN f.fixed<>'' THEN 1 END)
		FROM (SELECT v.scope||COALESCE('@'||h.id,'') scope,v.scope='in_use' used,h.id host FROM (SELECT 'all' scope UNION SELECT 'in_use') v,
		(SELECT NULL id UNION SELECT 0 WHERE EXISTS(SELECT 1 FROM hosts) UNION SELECT id FROM hosts) h) s
		JOIN targets t ON t.present=1 AND t.enabled=1 AND (s.used=0 OR t.in_use=1) AND (s.host IS NULL OR t.host_id=s.host)
		LEFT JOIN findings f ON f.target_id=t.id AND f.resolved_at=0 AND f.ignore_id=0 WHERE 1 GROUP BY s.scope
		ON CONFLICT(day,scope) DO UPDATE
			SET critical=excluded.critical,high=excluded.high,medium=excluded.medium,low=excluded.low,fixable=excluded.fixable`,
		time.Now().Format("2006-01-02"))
	return err
}

// snapshotAfterScans counts all findings of all hosts. This needs time, so it does not occur after each scan of a long
// queue, but only each minute and at the end.
func (a *App) snapshotAfterScans(idle bool) error {
	a.mu.Lock()
	due := a.snapshotOld && (idle || time.Since(a.snapshotAt) > time.Minute)
	if due {
		a.snapshotOld, a.snapshotAt = false, time.Now()
	}
	a.mu.Unlock()
	if !due {
		return nil
	}
	return a.snapshot()
}
