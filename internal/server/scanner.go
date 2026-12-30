package server

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

type App struct {
	cfg  Config
	db   *sql.DB
	wake chan struct{}

	users *sql.DB // The users and their sessions.
	tries limiter

	mu           sync.Mutex
	cancels      map[int64]context.CancelFunc // The scans that run now
	snapshotAt   time.Time                    // The last snapshot after a scan
	snapshotOld  bool                         // A scan changed the counts after that.
	dockerErr    string
	dangling     int
	danglingSize int64
	localAt      time.Time // The last report of the local agent.
	credMu       sync.Mutex
	updating     sync.Mutex
	sbomMu       sync.Mutex
	backupMu     sync.Mutex
	authMu       sync.Mutex
	hostMu       sync.Mutex // The files of the hosts.
	claimMu      sync.Mutex
	trivyDB      scannerData
	grypeDB      scannerData
}

func (a *App) runner() scan.Runner {
	return scan.Runner{DataDir: a.cfg.DataDir, DockerHost: a.cfg.DockerHost}
}

// ---- Settings ----

var defaultSettings = map[string]string{
	"rescan_hours": "24", "rescan_time": "03:00", "scan_scope": "in_use", "auto_scan": "1",
	"scan_secrets": "1", "scan_misconfig": "1", "scan_runtimes": "1", "check_updates": "1", "scan_upgrades": "1", "scan_compromise": "1", "last_full_run": "0",
	requireTOTP: "1", // Also the value if the database does not answer.
}

func (a *App) setting(k string) string {
	var v string
	if a.db.QueryRow("SELECT value FROM settings WHERE key=?", k).Scan(&v) != nil {
		return defaultSettings[k]
	}
	return v
}

func (a *App) setSetting(k, v string) error {
	_, err := a.db.Exec("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v)
	return err
}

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

// ---- Inventory ----

// saveInventory writes the images and containers of one host. Without an inventory, the host has no Docker.
func saveInventory(tx *sql.Tx, host int64, inv *docker.Inventory, ts int64) error {
	if _, err := tx.Exec("UPDATE targets SET last_seen=CASE WHEN present=1 THEN ? ELSE last_seen END,present=0,running=0,in_use=0,exposed=0,containers='[]' WHERE kind IN('image','container') AND host_id=?", ts, host); err != nil || inv == nil {
		return err
	}
	for _, im := range inv.Images {
		running := 0
		for _, c := range im.Containers {
			if c.State == "running" {
				running++
			}
		}
		cs, _ := json.Marshal(append([]docker.ContainerRef{}, im.Containers...))
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,size,created,containers,running,in_use,first_seen,last_seen)
			VALUES(?,'image',?,?,?,?,?,?,?,?,?) ON CONFLICT(host_id,kind,name) DO UPDATE SET update_checked=CASE WHEN image_id=excluded.image_id THEN update_checked ELSE 0 END,
			image_id=excluded.image_id,size=excluded.size,
			created=excluded.created,containers=excluded.containers,running=excluded.running,in_use=excluded.in_use,last_seen=excluded.last_seen,present=1`,
			host, im.Name, im.ImageID, im.Size, im.Created, string(cs), running, len(im.Containers) > 0, ts, ts); err != nil {
			return err
		}
	}
	for _, c := range inv.Containers {
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,image_name,running,in_use,project,service,workdir,wanted_image,first_seen,last_seen) VALUES(?,'container',?,?,?,?,1,?,?,?,?,?,?)
			ON CONFLICT(host_id,kind,name) DO UPDATE SET image_id=excluded.image_id,image_name=excluded.image_name,running=excluded.running,in_use=1,
			project=excluded.project,service=excluded.service,workdir=excluded.workdir,wanted_image=excluded.wanted_image,last_seen=excluded.last_seen,present=1`,
			host, c.Name, c.Hash, c.ImageName, c.Running, c.Project, c.Service, c.Workdir, c.Wanted, ts, ts); err != nil {
			return err
		}
		// "Internal" was a decision about a container without a public port. If it gets one, the user must decide again.
		if _, err := tx.Exec(`INSERT INTO reach(target_id,port) SELECT id,?3 FROM targets WHERE host_id=?1 AND kind='container' AND name=?2 ON CONFLICT DO UPDATE SET
			choice=CASE WHEN choice='internal' AND port<>?4 AND ?3=?4 THEN '' ELSE choice END,port=?3`, host, c.Name, reachOf(inv, c), portNetwork); err != nil {
			return err
		}
	}
	return applyReach(tx, host)
}

// hasContent is false if the agent did not send the contents of an image or directory yet.
const hasContent = " AND (t.kind NOT IN('image','dir') OR t.sbom_id=t.image_id)"

func scopeSQL(scope string) string {
	if scope == "in_use" {
		return " AND t.in_use=1"
	}
	return ""
}

// hostSQL limits a query to one host. 0 is the server on which Bilgewatch runs, and without a number there is no limit.
func hostSQL(q url.Values) string {
	if n, err := strconv.ParseUint(q.Get("host"), 10, 32); err == nil {
		return fmt.Sprintf(" AND t.host_id=%d", n)
	}
	return ""
}

func viewSQL(q url.Values) string { return scopeSQL(q.Get("scope")) + hostSQL(q) }

// queueNew adds a scan for each new target and for each tag that has a new image.
// A target of another host gets a maximum of one automatic scan each hour.
// It tries each image only one time. After a failure, the next scheduled rescan tries again.
func (a *App) queueNew() error {
	_, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,queued_at)
		SELECT t.id,'queued',CASE WHEN t.last_scan_at=0 THEN 'new target' WHEN t.tried_image_id='-' THEN 'new list' WHEN t.kind='dir' THEN 'files changed' WHEN t.kind='container' THEN 'configuration changed' WHEN t.kind='host' THEN 'packages changed' ELSE 'image changed' END,? FROM targets t
		WHERE t.present=1 AND t.enabled=1 AND (NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id) OR (t.kind NOT IN('registry','candidate') AND t.tried_image_id<>t.image_id AND t.tried_image_id<>''))
		AND (t.host_id=0 OR t.last_scan_at<unixepoch()-3600)
		AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id AND s.status IN('queued','running'))`+hasContent+scopeSQL(a.setting("scan_scope")), common.Now())
	a.kick()
	return err
}

func (a *App) queueAll(trigger, by string) (int64, error) {
	r, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,requested_by,queued_at) SELECT t.id,'queued',?,?,? FROM targets t
		WHERE t.present=1 AND t.enabled=1 AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id AND s.status IN('queued','running'))`+hasContent+scopeSQL(a.setting("scan_scope")), trigger, by, common.Now())
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	a.kick()
	return n, a.setSetting("last_full_run", strconv.FormatInt(common.Now(), 10))
}

func (a *App) queueOne(target int64, trigger, by string) error {
	_, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,requested_by,queued_at) SELECT id,'queued',?,?,? FROM targets
		WHERE id=? AND (present=1 OR kind='candidate') AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=targets.id AND s.status IN('queued','running'))`, trigger, by, common.Now(), target)
	a.kick()
	return err
}

func (a *App) kick() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// recoverScans puts open scans back into the queue. The time without the program does not count as waiting.
func (a *App) recoverScans() error {
	t := common.Now()
	// A scan that stops the program each time must not start again without an end.
	if _, err := a.db.Exec("UPDATE scans SET status='failed',finished_at=?,error='The program stopped three times during this scan.' WHERE status='running' AND restarts>=2", t); err != nil {
		return err
	}
	_, err := a.db.Exec("UPDATE scans SET restarts=restarts+(status='running'),status='queued',started_at=0,queued_at=? WHERE status IN('queued','running')", t)
	return err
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
		if errors.Is(a.db.QueryRow("SELECT 1 FROM targets WHERE image_id='sha256:'||?1 AND (?2='' AND kind NOT IN('registry','candidate') OR id=CAST(?2 AS INTEGER)) LIMIT 1", image, id).Scan(&x), sql.ErrNoRows) {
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

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

// applyIgnores connects the findings with their exceptions. After a scan, target limits this to its findings, because
// the work for all findings of many hosts needs more time than the scan. 0 is all findings.
// An exception for a finding is more exact than one for a package, so it is first.
func applyIgnores(x execer, target int64) error {
	_, err := x.Exec(`UPDATE findings SET ignore_id=n.v FROM (SELECT f.id fid, COALESCE((SELECT i.id FROM ignores i WHERE i.rule=f.rule
		AND (i.batch=0 AND (i.pkg='' OR i.pkg=f.pkg) OR i.batch>0 AND i.pkg=f.pkg AND i.eco=f.eco AND i.location=f.location) AND (i.urgent=1 OR NOT ` + urgent + `) AND (i.target_id IS NULL OR i.target_id=f.target_id) AND ` + activeIgnore + ` LIMIT 1),
		CASE WHEN ` + packageIgnorable + ` THEN (SELECT i.id FROM ignores i WHERE i.rule='' AND i.pkg=f.pkg AND (i.target_id IS NULL OR i.target_id=f.target_id)
			AND ` + ignoreEco + ` AND ` + ignoreVersion("f.installed") + ` AND ` + activeIgnore + ` LIMIT 1) END,0) v
		FROM findings f JOIN rules r ON r.id=f.rule WHERE (f.ignore_id<>0 OR f.rule IN(SELECT rule FROM ignores) OR f.pkg IN(SELECT pkg FROM ignores WHERE rule=''))` + onlyTarget(target) + `) n
		WHERE findings.id=n.fid AND findings.ignore_id<>n.v`)
	if err != nil {
		return err
	}
	return noteUrgent(x, target)
}

func onlyTarget(id int64) string {
	if id == 0 {
		return ""
	}
	return fmt.Sprintf(" AND f.target_id=%d ", id)
}

func (a *App) snapshot() error {
	_, err := a.db.Exec(`INSERT INTO snapshots(day,scope,critical,high,medium,low,fixable)
		SELECT ?,s.scope,COUNT(CASE WHEN f.sev=4 THEN 1 END),COUNT(CASE WHEN f.sev=3 THEN 1 END),COUNT(CASE WHEN f.sev=2 THEN 1 END),COUNT(CASE WHEN f.sev=1 THEN 1 END),COUNT(CASE WHEN f.fixed<>'' THEN 1 END)
		FROM (SELECT v.scope||COALESCE('@'||h.id,'') scope,v.scope='in_use' used,h.id host FROM (SELECT 'all' scope UNION SELECT 'in_use') v,
		(SELECT NULL id UNION SELECT 0 WHERE EXISTS(SELECT 1 FROM hosts) UNION SELECT id FROM hosts) h) s
		JOIN targets t ON t.present=1 AND t.enabled=1 AND (s.used=0 OR t.in_use=1) AND (s.host IS NULL OR t.host_id=s.host)
		LEFT JOIN findings f ON f.target_id=t.id AND f.resolved_at=0 AND f.ignore_id=0 WHERE 1 GROUP BY s.scope
		ON CONFLICT(day,scope) DO UPDATE SET critical=excluded.critical,high=excluded.high,medium=excluded.medium,low=excluded.low,fixable=excluded.fixable`,
		time.Now().Format("2006-01-02"))
	return err
}

// ---- Scan worker ----

type target struct {
	ID                  int64
	Kind, Name, ImageID string
	Size                int64
	Host                int64
}

// work runs the scans until the program stops.
func (a *App) work(ctx context.Context) {
	var wg sync.WaitGroup
	for range max(1, a.cfg.Scans) {
		wg.Go(func() { a.worker(ctx) })
	}
	wg.Wait()
}

func (a *App) worker(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		more := a.runNext(ctx)
		if err := a.snapshotAfterScans(!more); err != nil {
			log.Printf("snapshot: %v", err)
		}
		if more {
			continue
		}
		select {
		case <-ctx.Done():
		case <-a.wake:
		case <-tick.C:
		}
	}
}

// queueSQL gives the waiting scans in the order in which runNext takes them: scans that a user started, then this server,
// then newer versions of images, then the other hosts. These hosts take turns, so that a large host does not block the others.
func queueSQL(where string) string {
	return ` FROM (SELECT s.*,t.name,t.kind,t.host_id,t.image_id,t.size,t.running>0 run,t.in_use,t.host_id>0 OR t.kind='candidate' later,COALESCE(h.scanned_at,0) host_scan,
		ROW_NUMBER() OVER(PARTITION BY s.trigger='manual',t.host_id>0 OR t.kind='candidate',t.host_id ORDER BY t.running>0 DESC,t.in_use DESC,s.id) turn
		FROM scans s JOIN targets t ON t.id=s.target_id LEFT JOIN hosts h ON h.id=t.host_id WHERE s.status='queued'` + where + `)
	ORDER BY trigger='manual' DESC,later,host_id>0,turn,host_scan,run DESC,in_use DESC,id`
}

// onePull: a scan of an image in a registry downloads and unpacks the image. Only one at a time does this, because a
// prepared image can use much memory and disk space.
const onePull = " AND NOT(t.kind IN('registry','candidate') AND EXISTS(SELECT 1 FROM scans o JOIN targets ot ON ot.id=o.target_id WHERE o.status='running' AND ot.kind IN('registry','candidate')))"

// claim takes the next scan from the queue. ok is false if there is none.
func (a *App) claim(cancel context.CancelFunc) (id int64, t target, ok bool) {
	a.claimMu.Lock() // Two workers must not take the same scan, or two images from a registry.
	defer a.claimMu.Unlock()
	err := a.db.QueryRow("SELECT id,target_id,kind,name,image_id,size,host_id"+queueSQL(onePull)+" LIMIT 1").Scan(&id, &t.ID, &t.Kind, &t.Name, &t.ImageID, &t.Size, &t.Host)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("queue: %v", err)
		}
		return 0, t, false
	}
	a.mu.Lock()
	if a.cancels == nil {
		a.cancels = map[int64]context.CancelFunc{}
	}
	a.cancels[id] = cancel
	a.mu.Unlock()
	// A user can cancel the scan at this moment. Then the state is not "queued" anymore, and the scan must not run.
	r, err := a.db.Exec("UPDATE scans SET status='running',started_at=? WHERE id=? AND status='queued'", common.Now(), id)
	if err != nil {
		log.Printf("scan %d: %v", id, err)
		a.endClaim(id)
		return 0, t, false
	}
	if n, _ := r.RowsAffected(); n == 0 {
		a.endClaim(id)
		return 0, t, true
	}
	if t.Host != 0 { // The hosts take turns.
		if _, err := a.db.Exec("UPDATE hosts SET scanned_at=? WHERE id=?", time.Now().UnixMilli(), t.Host); err != nil {
			log.Printf("scan %d: %v", id, err)
		}
	}
	a.kick() // There can be work for the next worker.
	return id, t, true
}

func (a *App) endClaim(id int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.cancels, id)
}

// runNext does the next scan. It returns false if there is no work.
func (a *App) runNext(ctx context.Context) bool {
	sctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	id, t, ok := a.claim(cancel)
	if id == 0 {
		return ok
	}
	defer a.endClaim(id)
	if _, err := a.db.Exec("UPDATE targets SET tried_image_id=? WHERE id=?", t.ImageID, t.ID); err != nil {
		log.Printf("scan %d: %v", id, err)
	}
	start := time.Now()
	err := a.scan(sctx, id, t)
	if ctx.Err() != nil {
		return false // Shutdown: recoverScans puts the scan back into the queue.
	}
	if err != nil {
		status, msg := "failed", err.Error()
		if errors.Is(sctx.Err(), context.Canceled) {
			status, msg = "canceled", "A user canceled the scan."
		} else if errors.Is(sctx.Err(), context.DeadlineExceeded) {
			msg = "The scan stopped after 45 minutes."
		} else if t.Kind == "container" && errors.Is(err, docker.ErrNotFound) {
			status, msg = "canceled", "The container does not exist anymore." // For example "docker run --rm".
		}
		log.Printf("scan %s %q %s: %q", t.Kind, t.Name, status, msg)
		a.db.Exec("UPDATE scans SET status=?,finished_at=?,error=? WHERE id=?", status, common.Now(), msg, id)
		if status == "failed" {
			a.db.Exec("UPDATE targets SET last_error=? WHERE id=?", msg, t.ID)
		}
		return true
	}
	log.Printf("scan %s %q done in %s", t.Kind, t.Name, time.Since(start).Round(time.Second))
	a.mu.Lock()
	a.snapshotOld = true
	a.mu.Unlock()
	return true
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

// scanPlan tells which scanners run for a target, and which scanners the settings turn off.
// inspected is false if the agent did not look for secrets and wrong settings.
func (a *App) scanPlan(kind string, inspected, programs bool) (on, off []string) {
	if kind == "container" {
		return []string{"container"}, nil
	}
	on = []string{"vuln"}
	for _, x := range []struct {
		name, setting string
		applies       bool
	}{{"secret", "scan_secrets", kind != "host" && inspected}, {"misconfig", "scan_misconfig", kind != "host" && inspected}, {"runtime", "scan_runtimes", kind == "image" || programs || isRemote(kind)}} {
		if x.applies && a.setting(x.setting) == "1" {
			on = append(on, x.name)
		} else {
			off = append(off, x.name)
		}
	}
	return on, off
}

func trivyCommon(out string) []string {
	return []string{"--quiet", "--disable-telemetry", "--skip-version-check", "--skip-db-update", "--timeout", "45m", "--format", "json", "--list-all-pkgs", "--output", out}
}

func registryArgs(name string, on []string, out string) []string {
	// A registry can send a wrong layer under a known layer ID. In the shared
	// cache, that layer would hide the findings of other images.
	args := append([]string{"image", "--image-src", "remote", "--cache-backend", "memory"}, trivyCommon(out)...)
	scanners := "vuln"
	if slices.Contains(on, "secret") {
		scanners += ",secret"
	}
	if slices.Contains(on, "misconfig") {
		args = append(args, "--image-config-scanners", "misconfig")
	}
	return append(args, "--scanners", scanners, name)
}

// scan stops when the disk becomes full: a small layer can unpack to a very large file.
func (a *App) scan(ctx context.Context, scanID int64, t target) error {
	ctx, cancel := a.runner().WatchDisk(ctx)
	defer cancel(nil)
	err := a.scanTarget(ctx, scanID, t)
	if err != nil && errors.Is(context.Cause(ctx), scan.ErrDiskFull) {
		return scan.ErrDiskFull
	}
	return err
}

func (a *App) scanTarget(ctx context.Context, scanID int64, t target) error {
	tmp := filepath.Join(a.cfg.DataDir, "tmp", fmt.Sprintf("scan-%d", scanID))
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var from agent.ImageReport
	listed := t.Kind == "image" || t.Kind == "dir" // The agent made the list.
	if listed {
		var err error
		if from, err = a.hostImage(t.Host, t.ImageID); err != nil {
			return err
		}
	}
	on, off := a.scanPlan(t.Kind, isRemote(t.Kind) || from.Checks != nil, len(from.Programs) > 0)
	if t.Kind == "container" {
		c, err := a.hostContainer(t.Host, t.Name)
		if err != nil {
			return err
		}
		n := containerReport(c.Inspect)
		if a.setting("scan_compromise") != "1" {
			off = append(off, "compromise")
		} else if c.Programs != nil {
			on = append(on, "compromise")
			n.addCompromise(programFindings(c.Programs))
			if c.Programs.More {
				n.Missing, n.keep = []string{"compromise"}, func(f Finding) bool { return f.Class == "compromise" }
				n.Note = "Bilgewatch did not look for new programs in all changed files of this container. It has a very large number of these files, or names that are not valid. Attackers can use this to hide a program."
			}
		} else if c.Running {
			n.Warning, n.Missing = "The agent could not look for new programs in this container. See the log of the agent.", []string{"compromise"}
		}
		return a.save(scanID, t, &scan.Report{}, n, on, off)
	}
	out, kernel := filepath.Join(tmp, "report.json"), ""
	var args []string
	programs := ""
	var updates *agent.UpdateList
	var system *agent.Integrity
	var signs []agent.Sign
	ubuntuData := ubuntuUsual
	switch {
	case t.Kind == "host":
		root, from, err := a.hostRoot(t.Host, tmp)
		if err != nil {
			return err
		}
		if ubuntuData, err = useUbuntuPro(root, from, time.Now()); err != nil {
			return err
		}
		kernel, updates, system, signs = from.Kernel, from.Updates, from.System, from.Signs
		args = append(append([]string{"rootfs"}, trivyCommon(out)...), "--scanners", "vuln", "--pkg-types", "os", root)
	case !listed:
		args = registryArgs(t.Name, on, out)
	default:
		list := filepath.Join(tmp, "list.json")
		programs = filepath.Join(tmp, "programs.json")
		if err := errors.Join(os.WriteFile(list, from.List, 0o600), os.WriteFile(programs, from.Programs, 0o600)); err != nil {
			return err
		}
		args = append([]string{"sbom"}, append(trivyCommon(out), "--scanners", "vuln", list)...)
	}
	if err := a.trivy(ctx, tmp, args); err != nil {
		return err
	}
	f, err := os.Open(out)
	if err != nil {
		return err
	}
	defer f.Close()
	rep, err := scan.ParseReport(f)
	if err != nil {
		return err
	}
	if listed { // The list of packages has no build instructions.
		from.Meta.OS = rep.Metadata.OS
		rep.Metadata = from.Meta
		for _, r := range from.Checks {
			if !slices.Contains(on, "secret") {
				r.Secrets = nil
			}
			if !slices.Contains(on, "misconfig") {
				r.Misconfs = nil
			}
			rep.Results = append(rep.Results, r)
		}
	}
	warning := ""
	if slices.Contains(on, "runtime") {
		id := t.ImageID
		if isRemote(t.Kind) {
			id = rep.Metadata.ImageID
		}
		var err error
		if programs == "" {
			programs, err = a.listPrograms(ctx, tmp, t, id)
		}
		var res scan.Result
		if err == nil {
			res, err = a.matchPrograms(ctx, tmp, programs)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// The Trivy result is still good. Keep the earlier runtime findings.
			log.Printf("runtimes of %q: %q", t.Name, err)
			warning = "The scan for programs without a package failed: " + err.Error()
			on = slices.DeleteFunc(on, func(x string) bool { return x == "runtime" })
		} else {
			rep.Results = append(rep.Results, res)
		}
	}
	if ubuntuData == ubuntuEnded {
		rep.Metadata.OS.EOSL = true // The data for Ubuntu Pro hides this.
	}
	markForeign(updates, rep)
	dropWrongData(rep)
	vendors := a.setting("scan_runtimes") == "1"
	if vendors {
		// Without this result, the scan would close the earlier findings of these packages.
		if err := a.matchVendor(ctx, tmp, rep); err != nil {
			return fmt.Errorf("the scan of the packages from other sources failed: %w", err)
		}
	}
	limitFixes(updates, rep)
	if ubuntuData == ubuntuEnded {
		dropProFixes(rep)
	}
	n := normalize(rep, kernel)
	n.Warning = warning
	if o := rep.Metadata.OS; o.Family == "debian" && strings.HasSuffix(o.Name, "/sid") {
		n.Warning = strings.TrimSpace(n.Warning + " There is no vulnerability data for the packages of Debian testing and unstable.")
	}
	if o := rep.Metadata.OS; o.Family == "ubuntu" && o.EOSL && ubuntuData == ubuntuUsual {
		n.Warning = strings.TrimSpace(n.Warning + " There is no vulnerability data for the system packages, because the support of this Ubuntu release ended. Change to a newer release.")
	}
	n.addNote(orphanNote(updates, rep))
	if s := notChecked(rep, vendors); len(s) > 0 {
		n.addNote("Bilgewatch has no vulnerability data for these packages, because they do not come from the distribution. Read the security messages of their makers." + itemList(s, 20))
	}
	switch {
	case a.setting("scan_compromise") != "1":
		off = append(off, "compromise", "system")
	case t.Kind == "host":
		on = append(on, n.addHostChecks(system, signs)...)
	case a.setting("malware_since") != "":
		on = append(on, "compromise")
		fs, err := a.findMalware(n.Packages)
		if err != nil {
			return err
		}
		n.addCompromise(fs)
	}
	if t.Host != 0 {
		n.ownTexts()
	}
	if t.Host != 0 && (len(n.Packages) > 50000 || len(n.Findings) > 100000) {
		return errors.New("the list of packages from the other host is too large")
	}
	if err := a.save(scanID, t, rep, n, on, off); err != nil {
		return err
	}
	if t.Kind == "host" {
		return nil // The raw host report is very large, and the database has the data.
	}
	return gzipFile(f, a.reportPath(t.ID))
}

func (a *App) reportPath(id int64) string {
	return filepath.Join(a.cfg.DataDir, "reports", strconv.FormatInt(id, 10)+".json.gz")
}

func gzipFile(src *os.File, dst string) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	w, err := os.OpenFile(dst+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	_, err = io.Copy(z, src)
	if err := errors.Join(err, z.Close(), w.Close()); err != nil {
		os.Remove(dst + ".part")
		return err
	}
	return os.Rename(dst+".part", dst)
}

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
		VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,EXISTS(SELECT 1 FROM kev WHERE cve=?1),COALESCE((SELECT score FROM epss WHERE cve=?1),0)) ON CONFLICT(id) DO NOTHING`)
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
	rs, err := tx.Query("SELECT id,fp,resolved_at,class,eco,rule,pkg,location FROM findings WHERE target_id=?", t.ID)
	if err != nil {
		return err
	}
	for rs.Next() {
		var o old
		var fp string
		if err := rs.Scan(&o.id, &fp, &o.resolved, &o.f.Class, &o.f.Eco, &o.f.Rule, &o.f.Pkg, &o.f.Location); err != nil {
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

	ins, err := tx.Prepare(`INSERT INTO findings(target_id,fp,class,rule,pkg,eco,installed,fixed,status,sev,location,message,layer,first_seen,last_seen,baseline)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	// A resolved finding that comes back is a new finding.
	upd, err := tx.Prepare(`UPDATE findings SET installed=?,fixed=?,status=?,sev=?,message=?,layer=?,last_seen=?,
		first_seen=CASE WHEN resolved_at>0 THEN ? ELSE first_seen END,baseline=CASE WHEN resolved_at>0 THEN 0 ELSE baseline END,resolved_at=0 WHERE id=?`)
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
	if _, err := tx.Exec(`UPDATE targets SET sources=?,warning=?,last_scan_at=?,last_error='',scanned_image_id=?,os=?,eol=?,diff_ids=?,pkg_count=?,note=? WHERE id=?`,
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
