package main

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The server of Bilgewatch also has an agent, in its own container. It writes its reports into a shared
// folder, so Bilgewatch itself has no access to Docker or to the files of the server.

const (
	localBeat   = 10 * time.Minute // The local agent sends a report after this time also without a change.
	localSilent = 45 * time.Minute // The list of one image can need 30 minutes.
	requestFile = "request"        // Bilgewatch makes this file if the local agent must report now.
)

// runLocal reports about this server until the program stops.
func runLocal(ctx context.Context, cfg Config, spool string) error {
	for _, d := range []string{spool, cfg.DataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	cfg.DockerConfig = "" // The agent only reads local images.
	alive := func(g *agent) {
		if err := os.WriteFile(g.path("alive"), nil, 0o600); err != nil {
			log.Printf("local agent: %v", err)
		}
	}
	g := &agent{run: Runner{DataDir: cfg.DataDir, DockerHost: cfg.DockerHost}, spool: spool, scanDir: cfg.ScanDir, root: cfg.HostRoot, pause: time.Second}
	alive(g)
	last := ""
	for {
		g.readRequest()
		g.more = false
		msg := ""
		if err := g.send(ctx); err != nil {
			msg = err.Error()
		}
		if msg != last && msg != "" && ctx.Err() == nil {
			log.Printf("local agent: %s", msg)
		}
		last = msg
		alive(g)
		if !g.more || msg != "" {
			g.wait(ctx, time.Minute)
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func (g *agent) wait(ctx context.Context, d time.Duration) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for end := time.Now().Add(d); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(g.spool, requestFile)); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// readRequest: with the text "all", Bilgewatch lost the lists and needs all of them again.
func (g *agent) readRequest() {
	path := filepath.Join(g.spool, requestFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	os.Remove(path)
	g.again, g.all = true, string(b) == "all"
}

// localDirs returns the names of the folders in SCAN_DIR.
func (g *agent) localDirs() []string {
	es, _ := os.ReadDir(g.scanDir)
	out := []string{}
	for _, e := range es {
		if !e.IsDir() {
			continue
		}
		if !goodDir(e.Name()) {
			log.Printf("the folder %q has a name that Bilgewatch does not accept", e.Name())
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

// put writes a report into the shared folder.
func (g *agent) put(name string, body []byte) error {
	es, err := os.ReadDir(g.spool)
	if err != nil {
		return err
	}
	if len(es) > 20 {
		return errors.New("Bilgewatch does not read the reports now")
	}
	path := filepath.Join(g.spool, name)
	if err := os.WriteFile(path+".part", body, 0o600); err != nil {
		os.Remove(path + ".part")
		return err
	}
	return os.Rename(path+".part", path)
}

func agentHealth(c Config) error {
	st, err := os.Stat(filepath.Join(c.DataDir, "alive"))
	if err == nil && time.Since(st.ModTime()) > localSilent {
		err = errors.New("the local agent does not work")
	}
	return err
}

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
		err = os.Rename(f.Name(), filepath.Join(a.cfg.LocalIn, requestFile))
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

func (a *App) noteLocal(rep agentReport) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dockerErr = rep.DockerError
	if inv := rep.Inventory; inv != nil {
		a.dangling, a.danglingSize = inv.Dangling, inv.DanglingSize
	}
}

func goodDir(s string) bool {
	return s != "" && len(s) <= 300 && !strings.HasPrefix(s, "-") && !controlChar.MatchString(s) && strings.ToValidUTF8(s, "") == s
}
