package server

import (
	"context"
	"log"
	"path/filepath"
	"sync"
	"time"
)

// scannerData protects the vulnerability data of a scanner. Many scans can read it at the same time. But an update
// replaces the files, and a scan that reads them at this moment could miss vulnerabilities.
type scannerData struct {
	mu      sync.RWMutex
	checked time.Time
}

const (
	// The scanners decide if there is something to load. This is only the time between two questions.
	checkDataEach = 30 * time.Minute
	// While other scans read the data, a scan uses the present data. After this time, all new scans wait for the update.
	lateData = 3 * time.Hour
)

// use never blocks without looking at ctx: a user can cancel a scan that waits.
func (d *scannerData) use(ctx context.Context, update, run func() error) error {
	read := func(limit time.Duration) bool {
		if !d.mu.TryRLock() {
			return false
		}
		if time.Since(d.checked) < limit {
			return true
		}
		d.mu.RUnlock()
		return false
	}
	for {
		if read(checkDataEach) {
			defer d.mu.RUnlock()
			return run()
		}
		if d.mu.TryLock() { // No scan reads the data now.
			err := d.refresh(update)
			d.mu.Unlock()
			if err != nil {
				return err
			}
			continue
		}
		if read(lateData) {
			defer d.mu.RUnlock()
			return run()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (d *scannerData) refresh(update func() error) error {
	if time.Since(d.checked) < checkDataEach { // A different scan was faster.
		return nil
	}
	if err := update(); err != nil {
		return err
	}
	d.checked = time.Now()
	return nil
}

func (a *App) trivy(ctx context.Context, tmp string, args []string) error {
	return a.trivyDB.use(ctx, func() error {
		return a.runner().Trivy(ctx, tmp, []string{"image", "--download-db-only", "--quiet", "--disable-telemetry", "--skip-version-check"})
	}, func() error { return a.runner().Trivy(ctx, tmp, args) })
}

func (a *App) grype(ctx context.Context, tmp string, args ...string) error {
	return a.grypeDB.use(ctx, func() error {
		err := a.runner().Tool(ctx, tmp, "grype", "db", "update", "--quiet")
		if err == nil || ctx.Err() != nil {
			return err
		}
		a.cleanGrype()
		if old, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "grype", "*", "*.db")); len(old) == 0 {
			return err
		}
		// Grype refuses data that is older than five days. Until then, the old data is better than no result.
		log.Printf("the update of the Grype data failed: %v", err)
		return nil
	}, func() error { return a.runner().Tool(ctx, tmp, "grype", args...) })
}
