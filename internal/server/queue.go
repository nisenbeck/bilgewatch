package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

func (a *App) getScans(_ http.ResponseWriter, r *http.Request) (any, error) {
	// All hosts share one queue. For this reason the filter for a host changes only the history.
	const from = "SELECT s.*,t.name,t.host_id,t.kind FROM scans s JOIN targets t ON t.id=s.target_id WHERE s.status"
	out := map[string]any{}
	var err error
	if out["running"], err = rows(a.db, from+"='running' ORDER BY s.id"); err != nil {
		return nil, err
	}
	if out["queue"], err = rows(a.db, "SELECT id,target_id,name,kind,host_id,status,trigger,requested_by,queued_at"+queueSQL("")+" LIMIT 300"); err != nil {
		return nil, err
	}
	var queued int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM scans WHERE status='queued'").Scan(&queued); err != nil {
		return nil, err
	}
	out["queued"] = queued
	out["history"], err = rows(a.db, from+" NOT IN('running','queued')"+hostSQL(r.URL.Query())+" ORDER BY s.finished_at DESC,s.id DESC LIMIT 300")
	return out, err
}

func (a *App) postScan(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Target int64 `json:"target"`
		All    bool  `json:"all"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if err := a.refresh(r.Context()); err != nil {
		log.Printf("local agent: %v", err)
	}
	if in.All {
		n, err := a.queueAll("manual (all)", a.user(r))
		if err == nil {
			note(r, "All targets (%d)", n)
		}
		return map[string]any{"queued": n}, err
	}
	name, err := a.targetName(in.Target)
	if err != nil {
		return nil, err
	}
	var ready int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM targets t WHERE t.id=?"+hasContent, in.Target).Scan(&ready); err != nil {
		return nil, err
	}
	if ready == 0 {
		return nil, bad("The agent did not send the contents of this target yet.")
	}
	if err := a.queueOne(in.Target, "manual", a.user(r)); err != nil {
		return nil, err
	}
	note(r, "%s", name)
	return okay, nil
}

func (a *App) cancelScan(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.QueryRow("SELECT ("+fullName+" WHERE t.id=s.target_id) FROM scans s WHERE s.id=?", id).Scan(&name); err != nil {
		return nil, err
	}
	res, err := a.db.Exec("UPDATE scans SET status='canceled',finished_at=? WHERE id=? AND status='queued'", common.Now(), id)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	a.mu.Lock()
	if cancel := a.cancels[id]; cancel != nil {
		cancel()
		n = 1
	}
	a.mu.Unlock()
	if n > 0 {
		note(r, "%s", name)
	}
	return okay, nil
}

// queueNew adds a scan for each new target and for each tag that has a new image.
// A target of another host gets a maximum of one automatic scan each hour.
// It tries each image only one time. After a failure, the next scheduled rescan tries again.
func (a *App) queueNew() error {
	_, err := a.db.Exec(`INSERT INTO scans(target_id,status,trigger,queued_at)
		SELECT t.id,'queued',CASE WHEN t.last_scan_at=0 THEN 'new target' WHEN t.tried_image_id='-' THEN 'new list'
			WHEN t.kind='dir' THEN 'files changed' WHEN t.kind='container' THEN 'configuration changed'
			WHEN t.kind='host' THEN 'packages changed' ELSE 'image changed' END,? FROM targets t
		WHERE t.present=1 AND t.enabled=1
			AND (NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=t.id)
			OR (t.kind NOT IN('registry','candidate') AND t.tried_image_id<>t.image_id AND t.tried_image_id<>''))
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
		WHERE id=? AND (present=1 OR kind='candidate')
			AND NOT EXISTS(SELECT 1 FROM scans s WHERE s.target_id=targets.id AND s.status IN('queued','running'))`, trigger, by, common.Now(), target)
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
	if _, err := a.db.Exec(`UPDATE scans SET status='failed',finished_at=?,
		error='The program stopped three times during this scan.' WHERE status='running' AND restarts>=2`, t); err != nil {
		return err
	}
	_, err := a.db.Exec(`UPDATE scans SET restarts=restarts+(status='running'),status='queued',started_at=0,queued_at=?
		WHERE status IN('queued','running')`, t)
	return err
}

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
	return ` FROM (SELECT s.*,t.name,t.kind,t.host_id,t.image_id,t.size,t.running>0 run,t.in_use,t.host_id>0
		OR t.kind='candidate' later,COALESCE(h.scanned_at,0) host_scan,
		ROW_NUMBER() OVER(PARTITION BY s.trigger='manual',t.host_id>0 OR t.kind='candidate',t.host_id
			ORDER BY t.running>0 DESC,t.in_use DESC,s.id) turn
		FROM scans s JOIN targets t ON t.id=s.target_id LEFT JOIN hosts h ON h.id=t.host_id WHERE s.status='queued'` + where + `)
	ORDER BY trigger='manual' DESC,later,host_id>0,turn,host_scan,run DESC,in_use DESC,id`
}

// onePull: a scan of an image in a registry downloads and unpacks the image. Only one at a time does this, because a
// prepared image can use much memory and disk space.
const onePull = ` AND NOT(t.kind IN('registry','candidate')
	AND EXISTS(SELECT 1 FROM scans o JOIN targets ot ON ot.id=o.target_id
	WHERE o.status='running' AND ot.kind IN('registry','candidate')))`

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

const tryAgain = 5 * time.Second

// endScan tries until the database accepts the state. A scan that stays "running" would block its target and all images
// from a registry until the next start of the program.
func (a *App) endScan(ctx context.Context, id, target int64, status, msg string) {
	for {
		_, err := a.db.Exec("UPDATE scans SET status=?,finished_at=?,error=? WHERE id=?", status, common.Now(), msg, id)
		if err == nil && status == "failed" {
			_, err = a.db.Exec("UPDATE targets SET last_error=? WHERE id=?", msg, target)
		}
		if err == nil {
			return
		}
		log.Printf("scan %d: the database does not accept the result: %v", id, err)
		select {
		case <-ctx.Done():
			return // recoverScans puts the scan back into the queue.
		case <-time.After(tryAgain):
		}
	}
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
		a.endScan(ctx, id, t.ID, status, msg)
		return true
	}
	log.Printf("scan %s %q done in %s", t.Kind, t.Name, time.Since(start).Round(time.Second))
	a.mu.Lock()
	a.snapshotOld = true
	a.mu.Unlock()
	return true
}
