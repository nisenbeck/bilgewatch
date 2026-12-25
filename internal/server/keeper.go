package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/scan"
)

// The backup keeper is a separate container without a network. Only the keeper can write to the
// backup folder on the host. The scanner reads files from strangers: if an attacker takes control
// of it, the attacker can add backups, but cannot change one. Many new backups can still
// push out the old ones: on the same day at once, and all of them after 14 days.

const (
	keepDays      = 14 // One backup for each of the last days with a backup.
	keepNewestDay = 5  // More backups for the newest day.
	maxBackup     = 2 << 30
)

func RunKeeper(ctx context.Context, dir, listen string) error {
	// Only root can read the files, but all users can list the folder. Without this,
	// "docker compose build" fails for users that are not root.
	if err := os.Chmod(dir, 0o755); err != nil {
		log.Printf("backup folder: %v", err)
	}
	if err := os.Remove(listen); err != nil && !os.IsNotExist(err) {
		return err
	}
	l, err := net.Listen("unix", listen)
	if err != nil {
		return err
	}
	if err := os.Chmod(listen, 0o600); err != nil {
		return err
	}
	srv := &http.Server{Handler: keeperHandler(dir), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	log.Printf("backup keeper listens on %s", listen)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func keeperHandler(dir string) http.Handler {
	one := make(chan struct{}, 1) // One backup at a time.
	m := http.NewServeMux()
	m.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	m.HandleFunc("POST /backup", func(w http.ResponseWriter, r *http.Request) {
		one <- struct{}{}
		defer func() { <-one }()
		name, err := keep(dir, http.MaxBytesReader(w, r.Body, maxBackup), time.Now())
		if err != nil {
			log.Printf("backup: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("backup %s is ready", name)
	})
	return m
}

// keep writes one backup. The keeper selects the name, so the sender cannot replace a file.
func keep(dir string, src io.Reader, t time.Time) (string, error) {
	part := filepath.Join(dir, "new.part")
	if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	w, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer os.Remove(part)
	_, err = io.Copy(&carefulWriter{w: w, dir: dir}, src)
	if err := errors.Join(err, w.Sync(), w.Close()); err != nil {
		return "", err
	}
	name := "bilgewatch-" + t.Format("20060102-150405") + ".db.gz"
	if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
		return "", errors.New("a backup with this time exists already")
	}
	if err := os.Rename(part, filepath.Join(dir, name)); err != nil {
		return "", err
	}
	all, err := listBackups(dir)
	if err != nil {
		return "", err
	}
	for _, old := range outdated(all) {
		if err := os.Remove(filepath.Join(dir, old)); err != nil {
			log.Printf("old backup: %v", err)
		}
	}
	return name, nil
}

// carefulWriter stops before the disk of the host is full.
type carefulWriter struct {
	w   io.Writer
	dir string
}

func (c *carefulWriter) Write(b []byte) (int, error) {
	if free, ok := scan.FreeSpace(c.dir); ok && free < scan.MinFree {
		return 0, fmt.Errorf("less than %d GB of disk space is free", scan.MinFree>>30)
	}
	return c.w.Write(b)
}

// outdated returns the names to delete. The input is sorted, newest first.
func outdated(all []backupFile) []string {
	var out, days []string
	count := map[string]int{}
	for _, b := range all {
		day := strings.TrimPrefix(b.Name, "bilgewatch-")[:8]
		if !slices.Contains(days, day) {
			days = append(days, day)
		}
		count[day]++
		if len(days) > keepDays || (day != days[0] && count[day] > 1) || count[day] > keepNewestDay {
			out = append(out, b.Name)
		}
	}
	return out
}
