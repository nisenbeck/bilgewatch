// Package scan starts Trivy, Syft and Grype and reads their results.
package scan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Runner starts Trivy, Syft and Grype. The server and the agent use it.
type Runner struct {
	DataDir    string // It has the databases of the scanners, the logins for registries and the program lists.
	DockerHost string
}

func (r Runner) DockerConfigDir() string { return filepath.Join(r.DataDir, "docker") }

func (r Runner) SbomPath(imageID string) string {
	id := strings.TrimPrefix(imageID, "sha256:")
	return filepath.Join(r.DataDir, "sbom", filepath.Base(id)+".json")
}

func (r Runner) Trivy(ctx context.Context, tmp string, args []string) error {
	return r.run(ctx, "trivy", args, append(os.Environ(), "TMPDIR="+tmp, "TRIVY_CACHE_DIR="+filepath.Join(r.DataDir, "cache"), "DOCKER_HOST="+r.DockerHost, "DOCKER_CONFIG="+r.DockerConfigDir()))
}

func (r Runner) Tool(ctx context.Context, tmp, name string, args ...string) error {
	return r.run(ctx, name, args, append(os.Environ(),
		"TMPDIR="+tmp, "DOCKER_HOST="+r.DockerHost, "DOCKER_CONFIG="+r.DockerConfigDir(),
		"SYFT_CHECK_FOR_APP_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_CACHE_DIR="+filepath.Join(r.DataDir, "grype")))
}

func (r Runner) run(ctx context.Context, name string, args, environ []string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = environ
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = "..." + strings.ToValidUTF8(msg[len(msg)-2000:], "")
		}
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// WatchDisk returns a context that ends when the disk becomes full.
func (r Runner) WatchDisk(ctx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			if free, ok := FreeSpace(r.DataDir); ok && free < MinFree {
				cancel(ErrDiskFull)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return ctx, cancel
}

// listPrograms writes the programs without a package into the file. The SBOM of an image never changes. For this reason
// Syft reads each image only once. The image must have the ID in want, if want is not empty.
func (r Runner) ListPrograms(ctx context.Context, tmp, src, file, want string) error {
	if _, err := os.Stat(file); err == nil {
		return nil
	}
	full := filepath.Join(tmp, "syft.json")
	read := func() error {
		return r.Tool(ctx, tmp, "syft", "scan", src, "--override-default-catalogers", SyftCatalogers, "--select-catalogers", "-file", "--output", "json="+full)
	}
	err := read()
	if err != nil && ctx.Err() == nil {
		time.Sleep(5 * time.Second) // For example, the socket proxy starts again after an update.
		err = read()
	}
	if err != nil {
		return err
	}
	return KeepBinaries(full, file, want)
}

const MinFree = 1 << 30

var ErrDiskFull = errors.New("the scan stopped because less than 1 GB of disk space is free")

func FreeSpace(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true
}
