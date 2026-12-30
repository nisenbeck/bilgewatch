// bilgewatch: find vulnerabilities in Docker images, containers, directories and the host, and show the results.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	_ "time/tzdata"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/ingest"
	"bilgewatch/internal/scan"
	"bilgewatch/internal/server"
)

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
		if err := agent.Main(ctx, os.Args[1:]); err != nil {
			log.SetFlags(0)
			log.Fatal("bilgewatch-agent: ", err)
		}
		return
	}
	switch cmd {
	case "serve":
		err = server.Serve(ctx, server.LoadConfig())
	case "socket-proxy":
		err = agent.RunProxy(ctx, server.Env("PROXY_UPSTREAM", "/var/run/docker.sock"), server.Env("PROXY_LISTEN", "/run/docker-ro/docker.sock"), server.Env("HOST_ROOT", "/host"), 0o600)
	case "host-ports":
		err = agent.RunPorts(ctx, server.Env("PROXY_LISTEN", "/run/host-ports/ports.sock"), "/host/cgroup")
	case "backup-keeper":
		err = server.RunKeeper(ctx, server.Env("BACKUP_DIR", "/backup"), server.Env("KEEPER_LISTEN", "/run/backup/backup.sock"))
	case "agent-ingest":
		c := server.LoadConfig()
		err = ingest.Run(ctx, c.Listen, c.AgentIn, c.AgentAuth)
	case "local-agent":
		c := server.LoadConfig()
		err = agent.RunLocal(ctx, scan.Runner{DataDir: c.DataDir, DockerHost: c.DockerHost}, c.ScanDir, c.HostRoot, c.LocalIn)
	case "restore":
		err = server.RestoreCommand(server.LoadConfig(), os.Args[2:], os.Stdout, server.StopMain)
	case "admin":
		err = server.AdminCommand(server.LoadConfig(), os.Args[2:], os.Stdout)
	case "version":
		fmt.Println(server.Version)
	case "healthcheck":
		err = server.Healthcheck(server.LoadConfig())
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		log.Fatal(err)
	}
}
