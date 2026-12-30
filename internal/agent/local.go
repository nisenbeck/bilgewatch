package agent

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/scan"
)

// The server of Bilgewatch also has an agent, in its own container. It writes its reports into a shared
// folder, so Bilgewatch itself has no access to Docker or to the files of the server.

const (
	localBeat   = 10 * time.Minute // The local agent sends a report after this time also without a change.
	LocalSilent = 45 * time.Minute // The list of one image can need 30 minutes.
	RequestFile = "request"        // Bilgewatch makes this file if the local agent must report now.
)

// RunLocal reports about this server until the program stops.
func RunLocal(ctx context.Context, run scan.Runner, scanDir, root, spool string) error {
	for _, d := range []string{spool, run.DataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	alive := func(g *Agent) {
		if err := os.WriteFile(g.path("alive"), nil, 0o600); err != nil {
			log.Printf("local agent: %v", err)
		}
	}
	g := &Agent{Run: run, Spool: spool, ScanDir: scanDir, Root: root, Ports: portsSocket, Pause: time.Second}
	alive(g)
	last := ""
	for {
		g.readRequest()
		g.more = false
		msg := ""
		if err := g.Send(ctx); err != nil {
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

func (g *Agent) wait(ctx context.Context, d time.Duration) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for end := time.Now().Add(d); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(g.Spool, RequestFile)); err == nil {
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
func (g *Agent) readRequest() {
	path := filepath.Join(g.Spool, RequestFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	os.Remove(path)
	g.Again, g.all = true, string(b) == "all"
}

// localDirs returns the names of the folders in SCAN_DIR.
func (g *Agent) localDirs() []string {
	es, _ := os.ReadDir(g.ScanDir)
	out := []string{}
	for _, e := range es {
		if !e.IsDir() {
			continue
		}
		if !common.GoodDir(e.Name()) {
			log.Printf("the folder %q has a name that Bilgewatch does not accept", e.Name())
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

// put writes a report into the shared folder.
func (g *Agent) put(name string, body []byte) error {
	es, err := os.ReadDir(g.Spool)
	if err != nil {
		return err
	}
	if len(es) > 20 {
		return errors.New("Bilgewatch does not read the reports now")
	}
	path := filepath.Join(g.Spool, name)
	if err := os.WriteFile(path+".part", body, 0o600); err != nil {
		os.Remove(path + ".part")
		return err
	}
	return os.Rename(path+".part", path)
}

func Healthcheck(dataDir string) error {
	st, err := os.Stat(filepath.Join(dataDir, "alive"))
	if err == nil && time.Since(st.ModTime()) > LocalSilent {
		err = errors.New("the local agent does not work")
	}
	return err
}
