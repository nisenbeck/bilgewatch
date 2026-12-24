package main

import (
	"bytes"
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
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type App struct {
	cfg    Config
	db     *sql.DB
	docker *Docker
	wake   chan struct{}

	mu            sync.Mutex
	currentID     int64
	cancelCurrent context.CancelFunc
	dockerErr     string
	dangling      int
	danglingSize  int64
	discoverMu    sync.Mutex
	credMu        sync.Mutex
	updating      sync.Mutex
	sbomMu        sync.Mutex
	backupMu      sync.Mutex
	authMu        sync.Mutex
	hostMu        sync.Mutex // The files of the other hosts.
}

func now() int64 { return time.Now().Unix() }

// ---- Settings ----

var defaultSettings = map[string]string{
	"rescan_hours": "24", "rescan_time": "03:00", "scan_scope": "in_use", "auto_scan": "1",
	"scan_secrets": "1", "scan_misconfig": "1", "scan_runtimes": "1", "check_updates": "1", "scan_upgrades": "1", "last_full_run": "0",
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

func (a *App) discover(ctx context.Context) error {
	a.discoverMu.Lock()
	defer a.discoverMu.Unlock()
	inv, dockerErr := a.docker.Inventory(ctx)
	a.mu.Lock()
	a.dockerErr = ""
	if dockerErr != nil {
		a.dockerErr = dockerErr.Error()
	}
	a.mu.Unlock()

	ts := now()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if dockerErr == nil {
		if err := saveInventory(tx, 0, inv, ts); err != nil {
			return err
		}
	}
	upsert := func(kind, name string) error {
		_, err := tx.Exec(`INSERT INTO targets(kind,name,in_use,first_seen,last_seen) VALUES(?,?,1,?,?)
			ON CONFLICT(host_id,kind,name) DO UPDATE SET present=1,in_use=1,last_seen=excluded.last_seen`, kind, name, ts, ts)
		return err
	}
	if _, err := tx.Exec("UPDATE targets SET present=0,in_use=0 WHERE kind IN('dir','host') AND host_id=0"); err != nil {
		return err
	}
	entries, _ := os.ReadDir(a.cfg.ScanDir)
	for _, e := range entries {
		if e.IsDir() {
			if err := upsert("dir", e.Name()); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(filepath.Join(a.cfg.HostRoot, "etc/os-release")); err == nil {
		if err := upsert("host", a.cfg.HostLabel); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if dockerErr == nil {
		a.mu.Lock()
		a.dangling, a.danglingSize = inv.Dangling, inv.DanglingSize
		a.mu.Unlock()
	}
	return dockerErr
}

// saveInventory writes the images and containers of one host. Without an inventory, the host has no Docker.
func saveInventory(tx *sql.Tx, host int64, inv *inventory, ts int64) error {
	if _, err := tx.Exec("UPDATE targets SET present=0,running=0,in_use=0,exposed=0,containers='[]' WHERE kind IN('image','container') AND host_id=?", host); err != nil || inv == nil {
		return err
	}
	for _, im := range inv.Images {
		running, exposed := 0, false
		for _, c := range im.Containers {
			if c.State == "running" {
				running++
				exposed = exposed || c.Exposed
			}
		}
		cs, _ := json.Marshal(append([]containerRef{}, im.Containers...))
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,size,created,containers,running,in_use,exposed,first_seen,last_seen)
			VALUES(?,'image',?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host_id,kind,name) DO UPDATE SET update_checked=CASE WHEN image_id=excluded.image_id THEN update_checked ELSE 0 END,
			image_id=excluded.image_id,exposed=excluded.exposed,size=excluded.size,
			created=excluded.created,containers=excluded.containers,running=excluded.running,in_use=excluded.in_use,last_seen=excluded.last_seen,present=1`,
			host, im.Name, im.ImageID, im.Size, im.Created, string(cs), running, len(im.Containers) > 0, exposed, ts, ts); err != nil {
			return err
		}
	}
	for _, c := range inv.Containers {
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,image_name,running,in_use,exposed,project,service,workdir,wanted_image,first_seen,last_seen) VALUES(?,'container',?,?,?,?,1,?,?,?,?,?,?,?)
			ON CONFLICT(host_id,kind,name) DO UPDATE SET image_id=excluded.image_id,image_name=excluded.image_name,running=excluded.running,in_use=1,exposed=excluded.exposed,
			project=excluded.project,service=excluded.service,workdir=excluded.workdir,wanted_image=excluded.wanted_image,last_seen=excluded.last_seen,present=1`,
			host, c.Name, c.Hash, c.ImageName, c.Running, c.Running && c.Exposed, c.Project, c.Service, c.Workdir, c.Wanted, ts, ts); err != nil {
			return err
		}
	}
	return nil
}

// hasContent is false for an image of another host if its agent did not send the contents yet.
const hasContent = " AND (t.host_id=0 OR t.kind<>'image' OR t.sbom_id=t.image_id)"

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
// It tries each image only one time. After a failure, the next scheduled rescan tries again.
func (a *App) queueNew() error {
	_, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,queued_at)
		SELECT t.id,'queued',CASE WHEN t.last_scan_at=0 THEN 'new target' WHEN t.kind='container' THEN 'configuration changed' WHEN t.kind='host' THEN 'packages changed' ELSE 'image changed' END,? FROM targets t
		WHERE t.present=1 AND t.enabled=1 AND (NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id) OR ((t.kind IN('image','container') OR t.kind='host' AND t.host_id>0) AND t.tried_image_id<>t.image_id AND t.tried_image_id<>''))
		AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id AND s.status IN('queued','running'))`+hasContent+scopeSQL(a.setting("scan_scope")), now())
	a.kick()
	return err
}

func (a *App) queueAll(trigger, by string) (int64, error) {
	r, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,requested_by,queued_at) SELECT t.id,'queued',?,?,? FROM targets t
		WHERE t.present=1 AND t.enabled=1 AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id AND s.status IN('queued','running'))`+hasContent+scopeSQL(a.setting("scan_scope")), trigger, by, now())
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	a.kick()
	return n, a.setSetting("last_full_run", strconv.FormatInt(now(), 10))
}

func (a *App) queueOne(target int64, trigger, by string) error {
	_, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,requested_by,queued_at) SELECT id,'queued',?,?,? FROM targets
		WHERE id=? AND (present=1 OR kind='candidate') AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=targets.id AND s.status IN('queued','running'))`, trigger, by, now(), target)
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
	_, err := a.db.Exec("UPDATE scans SET status='queued',started_at=0,queued_at=? WHERE status IN('queued','running')", now())
	return err
}

// engine changes when a new version of this program finds more. All targets then get a new scan.
const engine = "2"

func (a *App) scheduler(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for i := 0; ; i++ {
		if err := a.discover(ctx); err != nil {
			log.Printf("inventory: %v", err)
		}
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

func (a *App) housekeeping() error {
	t := now()
	const day = 86400
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{"DELETE FROM findings WHERE resolved_at>0 AND resolved_at<?", t - 90*day},
		{"DELETE FROM scans WHERE status NOT IN('queued','running') AND queued_at<?", t - 180*day},
		{"DELETE FROM targets WHERE present=0 AND kind<>'registry' AND last_seen<?", t - 30*day},
		{"DELETE FROM targets WHERE present=0 AND kind='container' AND last_seen<?", t - 7*day},
		{"DELETE FROM host_codes WHERE until<?", t},
		{"DELETE FROM audit WHERE at<?", t - auditDays*day},
	} {
		if _, err := a.db.Exec(q.sql, q.arg); err != nil {
			return err
		}
	}
	if _, err := a.automatic("Exception ended", "DELETE FROM ignores WHERE expires_at>0 AND expires_at<? RETURNING "+ignoreText+" detail", t); err != nil {
		return err
	}
	sboms, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "sbom", "*.json"))
	for _, f := range sboms {
		var x int
		if errors.Is(a.db.QueryRow("SELECT 1 FROM targets WHERE image_id='sha256:'||?", strings.TrimSuffix(filepath.Base(f), ".json")).Scan(&x), sql.ErrNoRows) {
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
	if err := applyIgnores(a.db); err != nil {
		return err
	}
	return a.snapshot()
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func applyIgnores(x execer) error {
	_, err := x.Exec(`UPDATE findings SET ignore_id=n.v FROM (SELECT f.id fid, COALESCE((SELECT i.id FROM ignores i WHERE i.rule=f.rule
		AND (i.pkg='' OR i.pkg=f.pkg) AND (i.target_id IS NULL OR i.target_id=f.target_id) AND (i.expires_at=0 OR i.expires_at>?) LIMIT 1),0) v
		FROM findings f WHERE f.ignore_id<>0 OR f.rule IN(SELECT rule FROM ignores)) n WHERE findings.id=n.fid AND findings.ignore_id<>n.v`, now())
	return err
}

func (a *App) snapshot() error {
	_, err := a.db.Exec(`INSERT INTO snapshots(day,scope,critical,high,medium,low,fixable)
		SELECT ?,s.scope,COUNT(CASE WHEN f.sev=4 THEN 1 END),COUNT(CASE WHEN f.sev=3 THEN 1 END),COUNT(CASE WHEN f.sev=2 THEN 1 END),COUNT(CASE WHEN f.sev=1 THEN 1 END),COUNT(CASE WHEN f.fixed<>'' THEN 1 END)
		FROM (SELECT v.scope||COALESCE('@'||h.id,'') scope,v.scope='in_use' used,h.id host FROM (SELECT 'all' scope UNION SELECT 'in_use') v,
		(SELECT NULL id UNION SELECT 0 WHERE EXISTS(SELECT 1 FROM hosts) UNION SELECT id FROM hosts) h) s
		JOIN targets t ON t.present=1 AND t.enabled=1 AND (s.used=0 OR t.in_use=1) AND (s.host IS NULL OR t.host_id=s.host)
		JOIN findings f ON f.target_id=t.id AND f.resolved_at=0 AND f.ignore_id=0 WHERE 1 GROUP BY s.scope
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

func (a *App) worker(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		if a.runNext(ctx) {
			continue
		}
		select {
		case <-ctx.Done():
		case <-a.wake:
		case <-tick.C:
		}
	}
}

// runNext scans one target at a time. Trivy locks its cache, and one scan keeps the load low.
func (a *App) runNext(ctx context.Context) bool {
	var id int64
	var t target
	err := a.db.QueryRow(`SELECT s.id,t.id,t.kind,t.name,t.image_id,t.size,t.host_id FROM scans s JOIN targets t ON t.id=s.target_id WHERE s.status='queued'
		ORDER BY s.trigger='manual' DESC,t.running>0 DESC,t.in_use DESC,s.id LIMIT 1`).Scan(&id, &t.ID, &t.Kind, &t.Name, &t.ImageID, &t.Size, &t.Host)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("queue: %v", err)
		}
		return false
	}
	sctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	a.mu.Lock()
	a.currentID, a.cancelCurrent = id, cancel
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.currentID, a.cancelCurrent = 0, nil; a.mu.Unlock() }()

	r, err := a.db.Exec("UPDATE scans SET status='running',started_at=? WHERE id=? AND status='queued'", now(), id)
	if err != nil {
		log.Printf("scan %d: %v", id, err)
		return false
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return true // A user canceled the scan at this moment.
	}
	if _, err := a.db.Exec("UPDATE targets SET tried_image_id=? WHERE id=?", t.ImageID, t.ID); err != nil {
		log.Printf("scan %d: %v", id, err)
	}
	start := time.Now()
	err = a.scan(sctx, id, t)
	if ctx.Err() != nil {
		return false // Shutdown: recoverScans puts the scan back into the queue.
	}
	if err != nil {
		status, msg := "failed", err.Error()
		if errors.Is(sctx.Err(), context.Canceled) {
			status, msg = "canceled", "A user canceled the scan."
		} else if errors.Is(sctx.Err(), context.DeadlineExceeded) {
			msg = "The scan stopped after 45 minutes."
		} else if t.Kind == "container" && errors.Is(err, errNotFound) {
			status, msg = "canceled", "The container does not exist anymore." // For example "docker run --rm".
		}
		log.Printf("scan %s %q %s: %s", t.Kind, t.Name, status, msg)
		a.db.Exec("UPDATE scans SET status=?,finished_at=?,error=? WHERE id=?", status, now(), msg, id)
		if status == "failed" {
			a.db.Exec("UPDATE targets SET last_error=? WHERE id=?", msg, t.ID)
		}
		return true
	}
	log.Printf("scan %s %q done in %s", t.Kind, t.Name, time.Since(start).Round(time.Second))
	if err := a.snapshot(); err != nil {
		log.Printf("snapshot: %v", err)
	}
	return true
}

// scanPlan tells which scanners run for a target, and which scanners the settings turn off.
func (a *App) scanPlan(kind string, host int64) (on, off []string) {
	if kind == "container" {
		return []string{"container"}, nil
	}
	on = []string{"vuln"}
	for _, x := range []struct {
		name, setting string
		applies       bool
	}{{"secret", "scan_secrets", kind != "host" && host == 0}, {"misconfig", "scan_misconfig", kind != "host" && host == 0}, {"runtime", "scan_runtimes", kind == "image" || isRemote(kind)}} {
		if x.applies && a.setting(x.setting) == "1" {
			on = append(on, x.name)
		} else {
			off = append(off, x.name)
		}
	}
	return on, off
}

func trivyCommon(out string) []string {
	return []string{"--quiet", "--disable-telemetry", "--skip-version-check", "--timeout", "45m", "--format", "json", "--list-all-pkgs", "--output", out}
}

func (a *App) trivyArgs(t target, on []string, out, root string) []string {
	misconf := slices.Contains(on, "misconfig")
	args := trivyCommon(out)
	scanners := []string{"vuln"}
	if slices.Contains(on, "secret") {
		scanners = append(scanners, "secret")
	}
	switch t.Kind {
	case "image", "registry", candidateKind:
		src, ref := "docker", t.ImageID
		if isRemote(t.Kind) {
			src, ref = "remote", t.Name
			// A registry can send a wrong layer under a known layer ID. In the shared
			// cache, that layer would hide the findings of other images.
			args = append(args, "--cache-backend", "memory")
		}
		args = append([]string{"image", "--image-src", src}, args...)
		if misconf {
			args = append(args, "--image-config-scanners", "misconfig")
		}
		return append(args, "--scanners", strings.Join(scanners, ","), ref)
	case "dir":
		if misconf {
			scanners = append(scanners, "misconfig")
		}
		args = append([]string{"filesystem"}, args...)
		return append(args, "--scanners", strings.Join(scanners, ","), filepath.Join(a.cfg.ScanDir, t.Name))
	}
	args = append([]string{"rootfs"}, args...)
	return append(args, "--scanners", "vuln", "--pkg-types", "os", root)
}

const minFree = 1 << 30

var errDiskFull = errors.New("the scan stopped because less than 1 GB of disk space is free")

func freeSpace(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true
}

// scan stops when the disk becomes full: a small layer can unpack to a very large file.
func (a *App) scan(ctx context.Context, scanID int64, t target) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			if free, ok := freeSpace(a.cfg.DataDir); ok && free < minFree {
				cancel(errDiskFull)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	err := a.scanTarget(ctx, scanID, t)
	if err != nil && errors.Is(context.Cause(ctx), errDiskFull) {
		return errDiskFull
	}
	return err
}

func (a *App) scanTarget(ctx context.Context, scanID int64, t target) error {
	tmp := filepath.Join(a.cfg.DataDir, "tmp", fmt.Sprintf("scan-%d", scanID))
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	on, off := a.scanPlan(t.Kind, t.Host)
	if t.Kind == "container" {
		var c containerInspect
		var err error
		if t.Host != 0 {
			c, err = a.hostContainer(t.Host, t.Name)
		} else {
			c, err = a.docker.Inspect(ctx, t.Name)
		}
		if err != nil {
			return err
		}
		return a.save(scanID, t, &Report{}, containerReport(c), on, off)
	}
	if t.Kind == "image" && t.Host == 0 {
		if free, ok := freeSpace(tmp); ok {
			if need := t.Size + t.Size/5 + minFree; free < need {
				return fmt.Errorf("not enough disk space: the scan needs approximately %d MB, but only %d MB are free", need>>20, free>>20)
			}
		}
	}
	out := filepath.Join(tmp, "report.json")
	root, kernel := a.cfg.HostRoot, ""
	if t.Kind == "host" {
		kernel = runningKernel()
		if t.Host != 0 {
			var err error
			if root, kernel, err = a.hostRoot(t.Host, tmp); err != nil {
				return err
			}
		}
	}
	args, programs := a.trivyArgs(t, on, out, root), ""
	var from imageReport
	if t.Kind == "image" && t.Host != 0 {
		var err error
		if from, err = a.hostImage(t.Host, t.ImageID); err != nil {
			return err
		}
		list := filepath.Join(tmp, "list.json")
		programs = filepath.Join(tmp, "programs.json")
		if err := errors.Join(os.WriteFile(list, from.List, 0o600), os.WriteFile(programs, from.Programs, 0o600)); err != nil {
			return err
		}
		args = append([]string{"sbom"}, append(trivyCommon(out), "--scanners", "vuln", list)...)
	}
	if err := a.runTrivy(ctx, tmp, args); err != nil {
		return err
	}
	f, err := os.Open(out)
	if err != nil {
		return err
	}
	defer f.Close()
	rep, err := parseReport(f)
	if err != nil {
		return err
	}
	if programs != "" { // The list of packages has no build instructions.
		from.Meta.OS = rep.Metadata.OS
		rep.Metadata = from.Meta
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
		var res rResult
		if err == nil {
			res, err = a.matchPrograms(ctx, tmp, programs)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// The Trivy result is still good. Keep the earlier runtime findings.
			log.Printf("runtimes of %q: %v", t.Name, err)
			warning = "The scan for programs without a package failed: " + err.Error()
			on = slices.DeleteFunc(on, func(x string) bool { return x == "runtime" })
		} else {
			rep.Results = append(rep.Results, res)
		}
	}
	n := normalize(rep, kernel)
	n.Warning = warning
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

func (a *App) runTrivy(ctx context.Context, tmp string, args []string) error {
	return a.run(ctx, "trivy", args, append(os.Environ(), "TMPDIR="+tmp, "TRIVY_CACHE_DIR="+filepath.Join(a.cfg.DataDir, "cache"), "DOCKER_HOST="+a.cfg.DockerHost, "DOCKER_CONFIG="+a.dockerConfigDir()))
}

func (a *App) run(ctx context.Context, name string, args, environ []string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = environ
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = "..." + strings.ToValidUTF8(msg[len(msg)-2000:], "")
		}
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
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

func runningKernel() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}

// save writes one scan result and calculates which findings are new and which are resolved.
func (a *App) save(scanID int64, t target, rep *Report, n Normalized, on, off []string) error {
	ts := now()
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
	for _, r := range n.Rules {
		ruleSt := ruleSt
		if r.Weak {
			ruleSt = weakSt
		}
		refs, _ := json.Marshal(append([]string{}, r.Refs...))
		if _, err := ruleSt.Exec(r.ID, r.Class, r.Title, r.Description, r.Resolution, r.URL, string(refs), r.CWE, r.CVSS, r.Published); err != nil {
			return err
		}
	}

	type old struct{ id, resolved int64 }
	existing := map[string]old{}
	rs, err := tx.Query("SELECT id,fp,resolved_at,class,eco FROM findings WHERE target_id=?", t.ID)
	if err != nil {
		return err
	}
	for rs.Next() {
		var o old
		var fp, class, eco string
		if err := rs.Scan(&o.id, &fp, &o.resolved, &class, &eco); err != nil {
			rs.Close()
			return err
		}
		if slices.Contains(on, source(class, eco)) {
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
		baseline := !csvHas(sources, source(f.Class, f.Eco))
		if !baseline {
			added++
		}
		if _, err := ins.Exec(t.ID, f.FP, f.Class, f.Rule, f.Pkg, f.Eco, f.Installed, f.Fixed, f.Status, f.Sev, f.Location, f.Message, f.Layer, ts, ts, baseline); err != nil {
			return err
		}
	}
	for _, o := range existing {
		if o.resolved == 0 {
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
		strings.Join(append(known, on...), ","), n.Warning, ts, t.ImageID, osName, m.OS.EOSL, strings.Join(m.DiffIDs, ","), len(n.Packages), n.Note, t.ID); err != nil {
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
	if err := applyIgnores(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE scans SET status='done',finished_at=?,critical=?,high=?,medium=?,low=?,new=?,resolved=? WHERE id=?`,
		now(), sev[4], sev[3], sev[2], sev[1], added, resolved, scanID); err != nil {
		return err
	}
	return tx.Commit()
}

type layerInfo struct {
	DiffID, Command, Created string
	Size                     int64
}

var secretValue = regexp.MustCompile(`(?i)([a-z0-9_]*(?:passw|pwd|secret|token|api_?key|private_?key|credential)[a-z0-9_]*)=("[^"]*"|'[^']*'|\S+)`)

// hideSecrets masks build arguments and variables that can contain a password.
func hideSecrets(s string) string { return secretValue.ReplaceAllString(s, "$1=***") }

// layersOf connects each file system layer with its build instruction.
func layersOf(m rMetadata) []layerInfo {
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
		out[i].Command, out[i].Created = hideSecrets(h.CreatedBy), h.Created
		i++
	}
	if i != len(out) { // The history is incomplete. A wrong instruction is worse than none.
		for j := range out {
			out[j].Command, out[j].Created = "", ""
		}
	}
	return out
}
