package server

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// RestoreCommand runs on the server with "docker compose exec". The web interface cannot restore a backup:
// an old state would bring back things that an admin removed.
func RestoreCommand(cfg Config, args []string, out io.Writer, restart func() bool) error {
	a := &App{cfg: cfg}
	if !a.backupsOn() {
		return errors.New("backups are off (BACKUP_DIR=off)")
	}
	if len(args) == 0 {
		all, err := a.backups()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Fprintln(out, "There is no backup.")
			return nil
		}
		for _, b := range all {
			fmt.Fprintf(out, "%s  %s  %6.1f MB\n", b.Name, time.Unix(b.Time, 0).Format("2006-01-02 15:04"), float64(b.Size)/1e6)
		}
		fmt.Fprintln(out, "\nTo restore one of them: bilgewatch restore <name>")
		return nil
	}
	name := filepath.Base(args[0])
	if len(args) > 1 || !backupName.MatchString(name) {
		return errors.New("this is not a valid backup name")
	}
	dbPath := filepath.Join(cfg.DataDir, "bilgewatch.db")
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("start Bilgewatch one time before you restore a backup: %w", err)
	}
	db, err := openDB(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	a.db = db
	if err := a.prepareRestore(name); err != nil {
		return err
	}
	fmt.Fprintln(out, "The backup is correct, and the present state is in a new backup.")
	if restart() {
		fmt.Fprintln(out, "Bilgewatch starts again with the restored data and then scans all targets.")
	} else {
		fmt.Fprintln(out, "Start the container again to use the restored data.")
	}
	return nil
}

// StopMain stops the main process of the container. Docker then starts the container again.
func StopMain() bool {
	b, err := os.ReadFile("/proc/1/cmdline")
	cmd := strings.Split(string(b), "\x00")
	return err == nil && os.Getpid() != 1 && filepath.Base(cmd[0]) == "bilgewatch" && syscall.Kill(1, syscall.SIGTERM) == nil
}
