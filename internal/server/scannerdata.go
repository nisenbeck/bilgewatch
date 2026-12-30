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

// The scanners decide if there is something to load. This is only the time between two questions.
const checkDataEach = 30 * time.Minute

func (d *scannerData) use(update, run func() error) error {
	for {
		d.mu.RLock()
		if time.Since(d.checked) < checkDataEach {
			defer d.mu.RUnlock()
			return run()
		}
		d.mu.RUnlock()
		if err := d.refresh(update); err != nil {
			return err
		}
	}
}

func (d *scannerData) refresh(update func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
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
	return a.trivyDB.use(func() error {
		return a.runner().Trivy(ctx, tmp, []string{"image", "--download-db-only", "--quiet", "--disable-telemetry", "--skip-version-check"})
	}, func() error { return a.runner().Trivy(ctx, tmp, args) })
}

func (a *App) grype(ctx context.Context, tmp string, args ...string) error {
	return a.grypeDB.use(func() error {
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
