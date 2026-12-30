// Package server has the web interface, the database, the scans and the backups.
package server

import (
	"bilgewatch/web"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/docker"
)

// version is the tag of the release. The build sets it.
var Version = "dev"

type Config struct {
	Listen, DataDir, ScanDir, HostRoot, HostLabel, DockerHost, DockerConfig, BackupDir, BackupSocket, AgentURL, AgentIn, AgentAuth, LocalIn string
	AllowedHosts                                                                                                                            []string
	Feeds                                                                                                                                   bool
	Scans                                                                                                                                   int // The number of scans at the same time
}

func Env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func LoadConfig() Config {
	c := Config{
		Listen:       Env("LISTEN", ":8080"),
		DataDir:      Env("DATA_DIR", "/data"),
		ScanDir:      Env("SCAN_DIR", "/scan"),
		HostRoot:     Env("HOST_ROOT", "/host"),
		HostLabel:    Env("HOST_LABEL", "docker-host"),
		DockerHost:   Env("DOCKER_HOST", "unix:///var/run/docker.sock"),
		DockerConfig: os.Getenv("DOCKER_CONFIG"),
		BackupDir:    Env("BACKUP_DIR", "/backup"),
		BackupSocket: Env("BACKUP_SOCKET", "/run/backup/backup.sock"),
		AgentURL:     strings.TrimRight(Env("AGENT_URL", ""), "/"),
		AgentIn:      Env("AGENT_IN", "/agents/in"),
		AgentAuth:    Env("AGENT_AUTH", "/agents/auth"),
		LocalIn:      Env("LOCAL_IN", "/local"),
		Feeds:        Env("THREAT_FEEDS", "on") != "off",
		Scans:        parallelScans(Env("PARALLEL_SCANS", ""), runtime.GOMAXPROCS(0)),
	}
	for _, h := range strings.Split(Env("ALLOWED_HOSTS", ""), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			c.AllowedHosts = append(c.AllowedHosts, h)
		}
	}
	return c
}

// parallelScans returns the number of scans at the same time. A small server gets only one, so that the scans do not
// slow down its other programs.
func parallelScans(value string, cpus int) int {
	if value != "" {
		if n, err := strconv.Atoi(value); err == nil && n >= 1 && n <= 16 {
			return n
		}
		log.Printf("PARALLEL_SCANS must be a number from 1 to 16, not %q", value)
	}
	if cpus < 4 {
		return 1
	}
	return 2
}

func Healthcheck(c Config) error {
	if sock := os.Getenv("PROXY_LISTEN"); sock != "" {
		return docker.New("unix://" + sock).Ping(context.Background())
	}
	if os.Getenv("AGENT_HEALTH") != "" {
		return agent.Healthcheck(c.DataDir)
	}
	cl, url := http.Client{Timeout: 4 * time.Second}, "http://keeper/ping"
	if sock := os.Getenv("KEEPER_LISTEN"); sock != "" {
		cl.Transport = docker.UnixTransport(sock)
	} else {
		_, port, err := net.SplitHostPort(c.Listen)
		if err != nil {
			return err
		}
		url = "http://127.0.0.1:" + port + "/healthz"
	}
	r, err := cl.Get(url)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return errors.New(r.Status)
	}
	return nil
}

func Serve(ctx context.Context, cfg Config) error {
	tmp := filepath.Join(cfg.DataDir, "tmp")
	// Large image exports go here. Files from an earlier crash are not useful.
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	for _, d := range []string{tmp, filepath.Join(cfg.DataDir, "reports"), filepath.Join(cfg.DataDir, "cache"), filepath.Join(cfg.DataDir, "sbom")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	dbPath := filepath.Join(cfg.DataDir, "bilgewatch.db")
	if err := applyRestore(cfg.DataDir, dbPath); err != nil {
		return err
	}
	db, err := openDB(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	users, err := openUsers(cfg.DataDir)
	if err != nil {
		return err
	}
	defer users.Close()

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	app := &App{cfg: cfg, db: db, users: users, wake: make(chan struct{}, 1)}
	app.cleanGrype()
	if err := app.recoverScans(); err != nil {
		return err
	}
	if err := app.writeDockerConfig(); err != nil {
		return err
	}
	// A cached SBOM is only good for the Syft version that made it.
	if v := toolVersion(ctx, "syft"); v != "" && app.setting("syft_release") != v {
		if app.setting("syft_release") != "" {
			old, _ := filepath.Glob(filepath.Join(cfg.DataDir, "sbom", "*.json"))
			for _, f := range old {
				os.Remove(f)
			}
		}
		if err := app.setSetting("syft_release", v); err != nil {
			return err
		}
	}
	go app.noteTools(ctx)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); app.work(ctx) }()
	if err := app.startLocal(); err != nil {
		return fmt.Errorf("local agent: %w", err)
	}
	go app.scheduler(ctx)
	go app.agentLoop(ctx)
	if cfg.AgentURL == "" {
		if err := app.writeAuth(); err != nil { // An ingest that still runs must refuse all hosts.
			log.Printf("agents: %v", err)
		}
	} else {
		if !agent.URLFormat.MatchString(cfg.AgentURL) {
			return errors.New("AGENT_URL must be an address with https://")
		}
		var name string
		if db.QueryRow("SELECT name FROM hosts WHERE name=? COLLATE NOCASE", cfg.HostLabel).Scan(&name) == nil {
			log.Printf("HOST_LABEL is %q, but a different host already has this name", name)
		}
		if err := app.writeAuth(); err != nil {
			return fmt.Errorf("agents: %w", err)
		}
	}
	if cfg.Feeds {
		go app.feedLoop(ctx)
	}

	srv := &http.Server{Addr: cfg.Listen, Handler: app.routes(web.Files), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	app.warnWithoutAdmin()
	log.Printf("bilgewatch %s listens on %s", Version, cfg.Listen)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-workerDone
	return nil
}
