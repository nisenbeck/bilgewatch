package server

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"bilgewatch/internal/agent"
)

// ---- The side of Bilgewatch ----

// startLocal reads the last report again and asks the local agent for a new one.
func (a *App) startLocal() error {
	a.localAt = time.Now()
	if rep, err := a.hostReport(0); err == nil {
		a.noteLocal(rep)
	}
	if err := os.MkdirAll(a.cfg.LocalIn, 0o700); err != nil {
		return err
	}
	lost, err := a.lostLists()
	if err != nil {
		return err
	}
	return a.askLocal(lost)
}

// lostLists is true if a list of this server is missing, for example after a restore.
func (a *App) lostLists() (bool, error) {
	if _, err := os.Stat(a.hostFile(0)); err != nil {
		return true, nil
	}
	ts, err := rows(a.db, "SELECT image_id FROM targets WHERE host_id=0 AND present=1 AND kind IN('image','dir')")
	for _, t := range ts {
		if _, err := os.Stat(a.hostImageFile(0, t["image_id"].(string))); err != nil {
			return true, nil
		}
	}
	return false, err
}

func (a *App) askLocal(all bool) error {
	text := "now"
	if all {
		text = "all"
	}
	// The local agent can also write in this folder. A new file and a rename do not follow a link of an attacker.
	f, err := os.CreateTemp(a.cfg.LocalIn, "request-*.part")
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), filepath.Join(a.cfg.LocalIn, agent.RequestFile))
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// refresh waits for a new report of the local agent. If the agent reads a large image, the report comes later.
func (a *App) refresh(ctx context.Context) error {
	a.mu.Lock()
	before := a.localAt
	a.mu.Unlock()
	if err := a.askLocal(false); err != nil {
		return err
	}
	for range 40 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		a.mu.Lock()
		done := a.localAt.After(before)
		a.mu.Unlock()
		if done {
			return nil
		}
	}
	log.Print("the local agent is busy, so its report comes later")
	return nil
}

func (a *App) noteLocal(rep agent.Report) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dockerErr = rep.DockerError
	if inv := rep.Inventory; inv != nil {
		a.dangling, a.danglingSize = inv.Dangling, inv.DanglingSize
	}
}
