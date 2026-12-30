package server

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"bilgewatch/internal/scan"
)

type App struct {
	cfg  Config
	db   *sql.DB
	wake chan struct{}

	users *sql.DB // The users and their sessions.
	tries limiter

	mu           sync.Mutex
	cancels      map[int64]context.CancelFunc // The scans that run now
	snapshotAt   time.Time                    // The last snapshot after a scan
	snapshotOld  bool                         // A scan changed the counts after that.
	dockerErr    string
	dangling     int
	danglingSize int64
	localAt      time.Time // The last report of the local agent.
	credMu       sync.Mutex
	updating     sync.Mutex
	sbomMu       sync.Mutex
	backupMu     sync.Mutex
	authMu       sync.Mutex
	hostMu       sync.Mutex // The files of the hosts.
	claimMu      sync.Mutex
	trivyDB      scannerData
	grypeDB      scannerData
}

func (a *App) runner() scan.Runner {
	return scan.Runner{DataDir: a.cfg.DataDir, DockerHost: a.cfg.DockerHost}
}
