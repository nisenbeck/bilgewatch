// bilgewatch: find vulnerabilities in Docker images, containers, directories and the host, and show the results.
package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"
)

//go:embed web
var webFS embed.FS

type Config struct {
	Listen, DataDir, ScanDir, HostRoot, HostLabel, DockerHost, UserHeader, DockerConfig, ProxySecret, BackupDir, BackupSocket, AgentURL, AgentIn, AgentAuth, LocalIn string
	AllowedHosts                                                                                                                                                     []string
	Admins                                                                                                                                                           []string
	Feeds, Roles                                                                                                                                                     bool
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func loadConfig() Config {
	c := Config{
		Listen:       env("LISTEN", ":8080"),
		DataDir:      env("DATA_DIR", "/data"),
		ScanDir:      env("SCAN_DIR", "/scan"),
		HostRoot:     env("HOST_ROOT", "/host"),
		HostLabel:    env("HOST_LABEL", "docker-host"),
		DockerHost:   env("DOCKER_HOST", "unix:///var/run/docker.sock"),
		UserHeader:   env("USER_HEADER", "X-Forwarded-User"),
		DockerConfig: os.Getenv("DOCKER_CONFIG"),
		ProxySecret:  env("PROXY_SECRET", ""),
		BackupDir:    env("BACKUP_DIR", "/backup"),
		BackupSocket: env("BACKUP_SOCKET", "/run/backup/backup.sock"),
		AgentURL:     strings.TrimRight(env("AGENT_URL", ""), "/"),
		AgentIn:      env("AGENT_IN", "/agents/in"),
		AgentAuth:    env("AGENT_AUTH", "/agents/auth"),
		LocalIn:      env("LOCAL_IN", "/local"),
		Feeds:        env("THREAT_FEEDS", "on") != "off",
	}
	for _, h := range strings.Split(env("ALLOWED_HOSTS", ""), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			c.AllowedHosts = append(c.AllowedHosts, h)
		}
	}
	// ADMINS="," has no name in it. Then nobody is an admin, because the roles are on.
	for _, u := range strings.Split(env("ADMINS", ""), ",") {
		if u = strings.TrimSpace(u); u != "" {
			c.Admins = append(c.Admins, u)
		}
	}
	c.Roles = env("ADMINS", "") != ""
	return c
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	if strings.HasPrefix(filepath.Base(os.Args[0]), "bilgewatch-agent") {
		if err := agentMain(ctx, os.Args[1:]); err != nil {
			log.SetFlags(0)
			log.Fatal("bilgewatch-agent: ", err)
		}
		return
	}
	switch cmd {
	case "serve":
		err = serve(ctx, loadConfig())
	case "socket-proxy":
		err = runSocketProxy(ctx, env("PROXY_UPSTREAM", "/var/run/docker.sock"), env("PROXY_LISTEN", "/run/docker-ro/docker.sock"), env("HOST_ROOT", "/host"), 0o600)
	case "backup-keeper":
		err = runBackupKeeper(ctx, env("BACKUP_DIR", "/backup"), env("KEEPER_LISTEN", "/run/backup/backup.sock"))
	case "agent-ingest":
		c := loadConfig()
		err = runIngest(ctx, c.Listen, c.AgentIn, c.AgentAuth)
	case "local-agent":
		c := loadConfig()
		err = runLocal(ctx, c, c.LocalIn)
	case "restore":
		err = restoreCommand(loadConfig(), os.Args[2:], os.Stdout, stopMain)
	case "healthcheck":
		err = healthcheck(loadConfig())
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func healthcheck(c Config) error {
	if sock := os.Getenv("PROXY_LISTEN"); sock != "" {
		return NewDocker("unix://" + sock).Ping(context.Background())
	}
	if os.Getenv("AGENT_HEALTH") != "" {
		return agentHealth(c)
	}
	cl, url := http.Client{Timeout: 4 * time.Second}, "http://keeper/ping"
	if sock := os.Getenv("KEEPER_LISTEN"); sock != "" {
		cl.Transport = unixTransport(sock)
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

func serve(ctx context.Context, cfg Config) error {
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

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	app := &App{cfg: cfg, db: db, wake: make(chan struct{}, 1)}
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
	go func() { defer close(workerDone); app.worker(ctx) }()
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
		if !agentURL.MatchString(cfg.AgentURL) {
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

	static, _ := fs.Sub(webFS, "web")
	srv := &http.Server{Addr: cfg.Listen, Handler: app.routes(static), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	switch {
	case !cfg.Roles:
		log.Print("ADMINS is not set: each user can change everything")
	case cfg.ProxySecret == "":
		log.Print("PROXY_SECRET is not set: local programs can send the name of an admin")
	}
	log.Printf("bilgewatch listens on %s", cfg.Listen)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-workerDone
	return nil
}
