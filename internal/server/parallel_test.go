package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParallelScans(t *testing.T) {
	for _, x := range []struct {
		value      string
		cpus, want int
	}{{"", 1, 1}, {"", 3, 1}, {"", 4, 2}, {"", 64, 2}, {"8", 1, 8}, {"0", 8, 2}, {"17", 8, 2}, {"x", 2, 1}} {
		if n := parallelScans(x.value, x.cpus); n != x.want {
			t.Errorf("%q with %d processors: %d", x.value, x.cpus, n)
		}
	}
}

// Workers take different scans, only one of them pulls an image, and a user can cancel one of the scans.
func TestClaim(t *testing.T) {
	a, h := testApp(t)
	for i, kind := range []string{"registry", "registry", "candidate", "image", "image"} {
		if _, err := a.db.Exec("INSERT INTO targets(id,kind,name,image_id,present,first_seen,last_seen) VALUES(?1,?2,'x'||?1,'sha256:'||?1,1,1,1)", 100+i, kind); err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec("INSERT INTO scans(id,target_id,status,trigger,queued_at) VALUES(?1,?1,'queued','manual',1)", 100+i); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	canceled, pulls, images := map[int64]*atomic.Bool{}, []int64{}, 0
	for range 8 {
		wg.Go(func() {
			was := &atomic.Bool{}
			id, tg, ok := a.claim(func() { was.Store(true) })
			if !ok {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if canceled[id] != nil {
				t.Errorf("two workers have the scan %d", id)
			}
			canceled[id] = was
			if tg.Kind == "image" {
				images++
			} else {
				pulls = append(pulls, id)
			}
		})
	}
	wg.Wait()
	if images != 2 || len(pulls) != 1 {
		t.Fatalf("%d images, pulls %v", images, pulls)
	}
	if w := call(h, "DELETE", fmt.Sprintf("/api/scans/%d", pulls[0]), ""); w.Code != 200 {
		t.Fatal(w.Body)
	}
	for id, was := range canceled {
		if was.Load() != (id == pulls[0]) {
			t.Errorf("scan %d: canceled %v", id, was.Load())
		}
	}
	// The next pull starts after the end of the first one.
	if _, err := a.db.Exec("UPDATE scans SET status='done' WHERE id=?", pulls[0]); err != nil {
		t.Fatal(err)
	}
	a.endClaim(pulls[0])
	if id, tg, ok := a.claim(func() {}); !ok || id == pulls[0] || tg.Kind == "image" {
		t.Error("no second pull", id, tg, ok)
	}
}

// An update of the vulnerability data waits for the scans that read it, and all scans wait for the update.
func TestScannerData(t *testing.T) {
	var d scannerData
	var updates, reading, most atomic.Int32
	fails := true
	update := func() error {
		if reading.Load() != 0 {
			t.Error("a scan reads the data during the update")
		}
		if fails {
			return os.ErrDeadlineExceeded
		}
		updates.Add(1)
		return nil
	}
	started := make(chan bool, 4)
	run := func() error {
		n := reading.Add(1)
		defer reading.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		started <- true
		for limit := time.Now().Add(5 * time.Second); most.Load() < 4 && time.Now().Before(limit); {
			time.Sleep(time.Millisecond)
		}
		return nil
	}
	if d.use(t.Context(), update, run) == nil || len(started) != 0 {
		t.Error("a scan ran without data")
	}
	fails = false
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := d.use(t.Context(), update, run); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if updates.Load() != 1 || most.Load() != 4 {
		t.Errorf("%d updates, %d scans at the same time", updates.Load(), most.Load())
	}
}

// A long scan must not use up the time of the others, and a user can cancel a scan that waits.
func TestScannerDataWait(t *testing.T) {
	d := scannerData{checked: time.Now().Add(-time.Hour)}
	d.mu.RLock() // A long scan
	ran := false
	if err := d.use(t.Context(), func() error { t.Error("an update while a scan reads the data"); return nil }, func() error { ran = true; return nil }); err != nil || !ran {
		t.Error("the present data is good enough:", err)
	}
	d.mu.RUnlock()
	d.checked = time.Now().Add(-lateData - time.Hour)
	d.mu.RLock()
	defer d.mu.RUnlock()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := d.use(ctx, nil, func() error { t.Error("the data is too old"); return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}

// The database can refuse a change for some time, for example if the disk is full.
func TestEndOfAScan(t *testing.T) {
	a, _ := testApp(t)
	if _, err := a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(900,'image','x',1,1);
		INSERT INTO scans(id,target_id,status,trigger,queued_at) VALUES(900,900,'running','x',1);
		CREATE TRIGGER full BEFORE UPDATE ON scans BEGIN SELECT RAISE(ABORT,'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(time.Second, func() { a.db.Exec("DROP TRIGGER full") })
	a.endScan(t.Context(), 900, 900, "failed", "why")
	if r, err := row(a.db, "SELECT s.status,s.error,t.last_error FROM scans s JOIN targets t ON t.id=s.target_id WHERE s.id=900"); err != nil || r["status"] != "failed" || r["error"] != "why" || r["last_error"] != "why" {
		t.Error("the scan blocks the queue:", r, err)
	}
}

// Without its own check, a scan would use an old list if Grype cannot load a new one. Grype refuses very old lists.
func TestGrypeUpdateFails(t *testing.T) {
	a, _ := testApp(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "grype"), []byte("#!/bin/sh\n[ \"$1\" != db ]"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.grype(context.Background(), t.TempDir(), "sbom:x"); err == nil {
		t.Error("a scan without data must fail")
	}
	dir := filepath.Join(a.cfg.DataDir, "grype", "6")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vulnerability.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.grype(context.Background(), t.TempDir(), "sbom:x"); err != nil {
		t.Error(err)
	}
}

// After a scan, only the findings of its target get new exceptions and times. All others stay as they are.
func TestIgnoresOfOneTarget(t *testing.T) {
	a, _ := testApp(t)
	x := func(q string) {
		t.Helper()
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	x(`INSERT INTO targets(id,kind,name,present,first_seen,last_seen) VALUES(101,'image','a',1,1,1),(102,'image','b',1,1,1);
		INSERT INTO rules(id,class,kev) VALUES('CVE-1','vuln',0),('CVE-2','vuln',1);
		INSERT INTO findings(id,target_id,fp,class,rule,pkg,sev,first_seen,last_seen) VALUES(1,101,'1','vuln','CVE-1','p',3,1,1),(2,102,'1','vuln','CVE-1','p',3,1,1),(3,101,'2','vuln','CVE-2','q',3,1,1),(4,102,'2','vuln','CVE-2','q',3,1,1);
		INSERT INTO ignores(id,rule,reason,created_at) VALUES(7,'CVE-1','x',1)`)
	state := func() (s string) {
		if err := a.db.QueryRow("SELECT (SELECT GROUP_CONCAT(id) FROM findings WHERE ignore_id=7)||' '||(SELECT GROUP_CONCAT(finding_id) FROM urgent_since)").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if err := applyIgnores(a.db, 101); err != nil || state() != "1 3" {
		t.Error(err, state())
	}
	if err := applyIgnores(a.db, 102); err != nil || state() != "1,2 3,4" {
		t.Error(err, state())
	}
	x("UPDATE rules SET kev=0")
	if err := applyIgnores(a.db, 102); err != nil || state() != "1,2 3" {
		t.Error(err, state())
	}
}

func TestSnapshotAfterScans(t *testing.T) {
	a, _ := testApp(t)
	count := func() (n int) {
		if err := a.db.QueryRow("SELECT COUNT(*) FROM snapshots").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := a.db.Exec("INSERT INTO targets(kind,name,present,first_seen,last_seen) VALUES('image','a',1,1,1)"); err != nil {
		t.Fatal(err)
	}
	a.snapshotOld, a.snapshotAt = true, time.Now()
	if err := a.snapshotAfterScans(false); err != nil || count() != 0 {
		t.Error("too early", err)
	}
	if err := a.snapshotAfterScans(true); err != nil || count() == 0 {
		t.Error("no counts at the end of the queue", err)
	}
}
