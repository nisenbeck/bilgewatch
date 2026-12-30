package server

import (
	"compress/gzip"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

// A backup is one compressed copy of the database: exceptions, settings, targets, findings and history.
// The registry logins are in a different file and are not part of it.

var backupName = regexp.MustCompile(`^bilgewatch-\d{8}-\d{6}\.db\.gz$`)

func (a *App) backupsOn() bool { return a.cfg.BackupDir != "off" }

type backupFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Time int64  `json:"time"`
}

func (a *App) backups() ([]backupFile, error) { return listBackups(a.cfg.BackupDir) }

// listBackups returns the files in the backup folder, newest first.
func listBackups(dir string) ([]backupFile, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := []backupFile{}
	for _, e := range es {
		if !backupName.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		t, err := time.ParseInLocation("20060102-150405", e.Name()[11:26], time.Local)
		if err != nil {
			continue
		}
		out = append(out, backupFile{e.Name(), st.Size(), t.Unix()})
	}
	slices.SortFunc(out, func(x, y backupFile) int { return strings.Compare(y.Name, x.Name) })
	return out, nil
}

// backup sends a copy of the database to the backup keeper. This process cannot write to the folder.
func (a *App) backup() error {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	return a.backupLocked()
}

func (a *App) backupLocked() (err error) {
	defer func() {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		a.setSetting("backup_error", msg)
	}()
	tmp, err := os.MkdirTemp(filepath.Join(a.cfg.DataDir, "tmp"), "backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// VACUUM INTO makes a complete copy, also while a scan writes.
	plain, packed := filepath.Join(tmp, "copy.db"), filepath.Join(tmp, "copy.db.gz")
	if _, err := a.db.Exec("VACUUM INTO ?", plain); err != nil {
		return err
	}
	f, err := os.Open(plain)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := gzipFile(f, packed); err != nil {
		return err
	}
	z, err := os.Open(packed)
	if err != nil {
		return err
	}
	defer z.Close()
	tr := docker.UnixTransport(a.cfg.BackupSocket)
	defer tr.CloseIdleConnections()
	r, err := (&http.Client{Transport: tr, Timeout: 10 * time.Minute}).Post("http://keeper/backup", "application/gzip", z)
	if err != nil {
		return fmt.Errorf("the backup container does not answer: %w", err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 500))
		return errors.New(strings.TrimSpace(string(b)))
	}
	return nil
}

// dailyBackup makes a backup if the newest one is not from today.
func (a *App) dailyBackup() {
	if !a.backupsOn() {
		return
	}
	all, err := a.backups()
	if err == nil && len(all) > 0 && time.Unix(all[0].Time, 0).Format("2006-01-02") == time.Now().Format("2006-01-02") {
		return
	}
	if err := a.backup(); err != nil {
		log.Printf("backup: %v", err)
	}
}

func restoreFile(dataDir string) string { return filepath.Join(dataDir, "restore.db") }

// prepareRestore checks a backup, saves the present state and then puts the checked file next to
// the database. The next start uses it. The rename is the last step: if the program stops before it,
// nothing changes.
func (a *App) prepareRestore(name string) error {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	src, err := os.Open(filepath.Join(a.cfg.BackupDir, name))
	if errors.Is(err, os.ErrNotExist) {
		return common.Fail(404, "This backup does not exist.")
	} else if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.MkdirTemp(filepath.Join(a.cfg.DataDir, "tmp"), "restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	plain := filepath.Join(tmp, "copy.db")
	if err := gunzip(src, plain); err != nil {
		return bad("The backup file is damaged: %v", err)
	}
	if err := checkBackup(plain); err != nil {
		return bad("This backup cannot be used: %v", err)
	}
	db, err := openDB(plain)
	if err != nil {
		return bad("This backup cannot be used: %v", err)
	}
	// The copy can contain the error of the backup before it. This error is not current.
	_, err = db.Exec(`INSERT INTO settings VALUES('engine','restore'),('require_totp','1'),('backup_error','')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value;` +
		// An old backup can have hosts that an admin deleted later. For this reason, an admin must accept each host again.
		"UPDATE hosts SET state='pending'; DELETE FROM host_codes")
	if err == nil {
		err = a.keepAudit(db, name)
	}
	if err := errors.Join(err, db.Close()); err != nil {
		return err
	}
	// Keep the present state, so that a user can undo the restore.
	if err := a.backupLocked(); err != nil {
		return common.Fail(500, "The restore did not start, because the backup of the present state failed: "+err.Error())
	}
	return os.Rename(plain, restoreFile(a.cfg.DataDir))
}

func gunzip(src io.Reader, dst string) error {
	z, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	w, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	const limit = 4 << 30
	n, err := io.Copy(w, io.LimitReader(z, limit))
	if err == nil && n == limit {
		err = errors.New("the file is too large")
	}
	return errors.Join(err, w.Close())
}

func checkBackup(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRow("PRAGMA quick_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return errors.New(result)
	}
	var version, tables, code int
	if err := db.QueryRow(`SELECT (SELECT user_version FROM pragma_user_version),
		COUNT(CASE WHEN type='table' AND name IN('targets','findings','ignores','settings') THEN 1 END),
		COUNT(CASE WHEN type IN('trigger','view') THEN 1 END) FROM sqlite_master`).Scan(&version, &tables, &code); err != nil {
		return err
	}
	switch {
	case tables != 4 || code != 0:
		return errors.New("it is not a Bilgewatch database")
	case version > firstSchema+len(dbSteps):
		return errors.New("it is from a newer version of Bilgewatch")
	case version < firstSchema:
		return errors.New("it is from a time before version 1.0.0")
	}
	return nil
}

// applyRestore runs at the start, before the database is open.
func applyRestore(dataDir, dbPath string) error {
	if _, err := os.Stat(restoreFile(dataDir)); err != nil {
		return nil
	}
	for _, f := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// The reports belong to target numbers of the earlier database. The next scan makes new ones.
	reports, _ := filepath.Glob(filepath.Join(dataDir, "reports", "*.json.gz"))
	for _, f := range reports {
		os.Remove(f)
	}
	log.Print("a backup replaces the database")
	return os.Rename(restoreFile(dataDir), dbPath)
}

func (a *App) getBackups(http.ResponseWriter, *http.Request) (any, error) {
	if !a.backupsOn() {
		return map[string]any{"on": false, "items": []backupFile{}}, nil
	}
	items, err := a.backups()
	if err != nil {
		items = []backupFile{}
	}
	return map[string]any{"on": true, "items": items, "keep": keepDays, "ready": err == nil}, nil
}

func (a *App) postBackup(_ http.ResponseWriter, r *http.Request) (any, error) {
	if !a.backupsOn() {
		return nil, bad("Backups are off.")
	}
	if err := a.backup(); err != nil {
		return nil, common.Fail(500, "The backup failed: "+err.Error())
	}
	note(r, "Backup by hand")
	return okay, nil
}

// ---- Self monitoring ----

type problem struct {
	Text string `json:"text"`
	Link string `json:"link"`
	Name string `json:"link_text"`
}

func (a *App) problems(dbUpdated int64) ([]problem, error) {
	out := []problem{}
	add := func(link, name, f string, args ...any) {
		out = append(out, problem{fmt.Sprintf(f, args...), link, name})
	}
	t := common.Now()
	const hour = 3600
	var hours int64
	fmt.Sscan(a.setting("rescan_hours"), &hours)

	a.mu.Lock()
	if a.dockerErr != "" {
		add("", "", "The local agent cannot read the data of Docker, so the inventory is not current: %s", a.dockerErr)
	}
	if !a.localAt.IsZero() && time.Since(a.localAt) > agent.LocalSilent {
		add("", "", "The local agent sent no report since %s. Look at its container log.", a.localAt.Format("2006-01-02 at 15:04"))
	}
	a.mu.Unlock()

	stolen, err := rows(a.db, "SELECT DISTINCT detail FROM audit WHERE action=? AND at>?", factorBlocked, t-24*hour)
	if err != nil {
		return nil, err
	}
	for _, x := range stolen {
		add("#/audit", "Show the audit log", "Somebody knows the password of %s, but sent wrong codes for the second factor. If this was not %s, reset the account.", x["detail"], x["detail"])
	}
	var stuck, failed, largest int64
	if err := a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM scans WHERE status IN('queued','running') AND queued_at<?),
		COUNT(CASE WHEN t.last_error<>'' OR t.warning<>'' THEN 1 END),
			COALESCE(MAX(CASE WHEN t.kind='image' AND t.host_id=0 THEN t.size END),0) FROM targets t
			WHERE t.present=1 AND t.enabled=1`, t-24*hour).Scan(&stuck, &failed, &largest); err != nil {
		return nil, err
	}
	// The age of the last good scan is not a sign for this: a scan can fail each day, and a target
	// can come into the scope after the last full run.
	if next := a.nextFullRun(); !next.IsZero() && t-next.Unix() > 2*hour {
		add("#/scans", "Show the scans", "The automatic rescan is late. It was due on %s.", next.Format("2006-01-02 at 15:04"))
	}
	if stuck > 0 {
		add("#/scans", "Show the scans", "The queue is slow: %d of its scans did not finish in 24 hours.", stuck)
	}
	var waits int64
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM targets t
		WHERE t.present=1 AND t.enabled=1 AND t.kind IN('image','dir') AND t.sbom_id<>t.image_id AND t.first_seen<?1
		AND t.last_scan_at<?1`+scopeSQL(a.setting("scan_scope")), t-(48+hours)*hour).Scan(&waits); err != nil {
		return nil, err
	}
	if hours > 0 && waits > 0 {
		add("#/inventory", "Show the inventory", "The agents did not send the contents of %d images or directories for more than two days, so these findings are old. See the logs of the agents.", waits)
	}
	if failed > 0 {
		add("#/inventory?show=failed", "Show them", "%s a failed or incomplete scan.", have(failed))
	}
	// Trivy gets new data at the start of a scan. Without rescans, old data is normal.
	if limit := 72 + hours; hours > 0 && dbUpdated > 0 && t-dbUpdated > limit*hour {
		add("", "", "The vulnerability data is %d days old. The download possibly fails.", (t-dbUpdated)/86400)
	}
	if a.cfg.Feeds {
		for _, f := range [][2]string{{"threats", "known attacks"}, {"epss", "the probability of attacks"}, {"lifecycles", "the end of support"}, {"malware", "malicious packages"}} {
			var last int64
			fmt.Sscan(a.setting("feed_"+f[0]), &last)
			if msg := a.setting("feeds_error"); strings.Contains(msg, f[0]+": ") && t-last > 72*hour {
				add("", "", "The data about %s is not current: %s", f[1], msg)
			}
		}
	}
	// A scan of a local image needs approximately this space for the export.
	if free, ok := scan.FreeSpace(a.cfg.DataDir); ok {
		if need := max(5<<30, largest+largest/5+scan.MinFree); free < need {
			add("#/actions?tab=cleanup", "Clean up", "Only %.1f GB of disk space are free. The scans can need %.1f GB.", float64(free)/1e9, float64(need)/1e9)
		}
	}
	if err := errors.Join(a.hostProblems(add), a.sourceProblems(add)); err != nil {
		return nil, err
	}
	if a.backupsOn() {
		all, err := a.backups()
		switch {
		case err != nil:
			add("#/backup", "Show the backups", "There is no backup: the backup folder is not available.")
		case a.setting("backup_error") != "":
			add("#/backup", "Show the backups", "The last backup failed: %s", a.setting("backup_error"))
		case len(all) > 0 && t-all[0].Time > 48*hour:
			add("#/backup", "Show the backups", "The newest backup is %d days old.", (t-all[0].Time)/86400)
		}
	}
	return out, nil
}

func have(n int64) string {
	if n == 1 {
		return "1 target has"
	}
	return fmt.Sprintf("%d targets have", n)
}
