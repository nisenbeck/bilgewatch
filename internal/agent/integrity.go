package agent

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// This file looks for files that an attacker changed or added: programs of the system that are different from their
// package, and programs in a container that are not in its image.

const (
	containerCheck = 50 * time.Minute // The local agent works each minute, and this check reads the disk.
)

const (
	dpkgWorks = 5 * time.Minute
)

const (
	maxAge = 48 * time.Hour // After this time, the agent does not send an old result again.
)

const (
	notReadable = "not readable"
)

// ---- Files of the packages ----

type Integrity struct {
	Files   int           `json:"files"` // The number of files with the correct checksum
	Changed []ChangedFile `json:"changed"`
	More    bool          `json:"more,omitempty"`
	Unread  []string      `json:"unread,omitempty"` // The agent must not read these programs.
}

type ChangedFile struct {
	Path    string `json:"path"`
	Package string `json:"package"`
}

var (
	systemFile = regexp.MustCompile(`^(usr/)?(s?bin|lib|lib32|lib64|libx32|libexec)/`)
	library    = regexp.MustCompile(`\.(so|ko)(\.|$)`)
)

// dpkgTime is the last change of the package database.
func dpkgTime(root string) (last time.Time) {
	for _, p := range []string{"status", "info", "updates"} {
		if st, err := os.Stat(filepath.Join(root, "var/lib/dpkg", p)); err == nil && st.ModTime().After(last) {
			last = st.ModTime()
		}
	}
	return last
}

// dpkgBusy ignores times in the future. If not, one wrong time would stop the checks forever.
func dpkgBusy(last time.Time) bool { return time.Since(last).Abs() < dpkgWorks }

// older is also true for a time in the future: the clock was wrong then, and the age is not known.
func older(t int64, limit time.Duration) bool {
	d := time.Since(time.Unix(t, 0))
	return d > limit || d < -time.Minute
}

// checkSystem compares programs and libraries with the checksums of their packages. It returns nothing if the agent
// cannot read the files, or if dpkg changes them at this moment.
func checkSystem(ctx context.Context, root string) *Integrity {
	before := dpkgTime(root)
	if dpkgBusy(before) {
		return nil
	}
	// dpkg-divert puts the file of a package into a different place, and a different file is there.
	moved := map[string]bool{}
	b, _ := os.ReadFile(filepath.Join(root, "var/lib/dpkg/diversions"))
	for i, l := range strings.Split(string(b), "\n") {
		if i%3 == 0 {
			moved[strings.TrimPrefix(l, "/usr")] = true
		}
	}
	out := &Integrity{Changed: []ChangedFile{}}
	lists, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/info/*.md5sums"))
	for _, l := range lists {
		f, err := os.Open(l)
		if err != nil {
			continue
		}
		pkg, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(l), ".md5sums"), ":")
		var owned []string
		for s := bufio.NewScanner(f); s.Scan() && ctx.Err() == nil; {
			sum, name, ok := strings.Cut(s.Text(), "  ")
			if !ok || !systemFile.MatchString(name) || moved[strings.TrimPrefix("/"+name, "/usr")] {
				continue
			}
			got := fileSum(root, name)
			if got == "" {
				continue
			}
			if got == sum {
				out.Files++
				continue
			}
			// If a new package replaces a file, the old package loses it from its list, but keeps the checksum.
			if owned == nil {
				b, _ := os.ReadFile(strings.TrimSuffix(l, ".md5sums") + ".list")
				owned = strings.Split(string(b), "\n")
			}
			if !slices.Contains(owned, "/"+name) {
				continue
			}
			if got == notReadable {
				if len(out.Unread) < docker.MaxChanged {
					out.Unread = append(out.Unread, docker.CleanPath("/"+name))
				}
				continue
			}
			if len(out.Changed) >= docker.MaxChanged {
				out.More = true
				continue
			}
			out.Changed = append(out.Changed, ChangedFile{docker.CleanPath("/" + name), docker.CleanPath(pkg)})
		}
		f.Close()
	}
	if ctx.Err() != nil || out.Files == 0 || !dpkgTime(root).Equal(before) {
		return nil
	}
	return out
}

// fileSum returns nothing if the file is not a program or library. A link in the place of a program is also a change:
// the list of checksums has only files.
func fileSum(root, name string) string {
	p := filepath.Join(root, name)
	st, err := os.Lstat(p)
	if err != nil && !strings.HasPrefix(name, "usr/") {
		p = filepath.Join(root, "usr", name) // The local agent has /usr, but not the links /bin and /lib.
		st, err = os.Lstat(p)
	}
	if errors.Is(err, os.ErrPermission) {
		return notReadable
	}
	if err == nil && st.Mode()&os.ModeSymlink != 0 && (strings.Contains(path.Dir("/"+name)+"/", "bin/") || library.MatchString(path.Base(name))) {
		return "link"
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 && !library.MatchString(path.Base(name)) {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return notReadable
	}
	defer f.Close()
	h := md5.New() // dpkg has no better checksums. To make a program with a given MD5 is still not possible.
	if _, err := io.Copy(h, f); err != nil {
		return notReadable
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SystemFiles does the check each day. If files are different, it looks again each hour, so a correction is soon visible.
func (g *Agent) SystemFiles(ctx context.Context) *Integrity {
	last := g.State.System
	wait := resend
	if last != nil && len(last.Changed) > 0 {
		wait = containerCheck
	}
	if last == nil || g.Again || older(g.State.SystemAt, wait) {
		if x := checkSystem(ctx, g.Root); x != nil {
			// A changed file stays in the result if the agent cannot read it anymore.
			for i := 0; last != nil && i < len(last.Changed) && len(x.Changed) < docker.MaxChanged; i++ {
				if f := last.Changed[i]; slices.Contains(x.Unread, f.Path) {
					x.Changed = append(x.Changed, f)
				}
			}
			g.State.System, g.State.SystemAt = x, common.Now()
		}
	}
	if older(g.State.SystemAt, maxAge) {
		return nil // The server then shows that the check does not work.
	}
	return g.State.System
}

func (x *Integrity) Check() error {
	if x == nil {
		return nil
	}
	if x.Files < 0 || len(x.Changed) > docker.MaxChanged || len(x.Unread) > docker.MaxChanged {
		return errors.New("the result for the system files is not valid")
	}
	for _, f := range x.Changed {
		if !common.GoodDir(f.Path) || f.Path[0] != '/' || !common.GoodDir(f.Package) {
			return errors.New("a system file is not valid")
		}
	}
	for _, p := range x.Unread {
		if !common.GoodDir(p) {
			return errors.New("a system file is not valid")
		}
	}
	return nil
}

type CheckedContainer struct {
	Time     int64            `json:"time"` // The last try
	Good     int64            `json:"good,omitempty"`
	Programs *docker.Programs `json:"programs"`
}

// servePrograms sends only the programs that are not in the image. The other changed files stay in the proxy, because
// their names can tell something about the data.
func servePrograms(w http.ResponseWriter, r *http.Request, d *docker.Client, id string) {
	out, err := d.Slow().NewPrograms(r.Context(), id)
	if errors.Is(err, docker.ErrNotFound) {
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
		return
	} else if err != nil {
		log.Printf("programs of a container: %v", err)
		http.Error(w, `{"message":"the Docker call failed"}`, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// lookIntoContainers adds the new programs to each container that runs.
func (g *Agent) lookIntoContainers(ctx context.Context, d *docker.Client, inv *docker.Inventory) {
	last := g.State.Containers
	g.State.Containers = map[string]CheckedContainer{}
	for i := range inv.Containers {
		c := &inv.Containers[i]
		id := c.Inspect.ID
		x, ok := last[id]
		if c.Running && (!ok || g.Again || older(x.Time, containerCheck)) {
			var p docker.Programs
			if err := d.Slow().Get(ctx, "/containers/"+id+"/changes", nil, &p); err == nil {
				x.Programs, x.Good = &p, common.Now()
			} else if !errors.Is(err, docker.ErrNotFound) {
				log.Printf("programs of the container %s: %v", c.Name, err)
			}
			if x.Time, ok = common.Now(), true; older(x.Good, maxAge) {
				x.Programs = nil // The server then shows that the check does not work.
			}
		}
		if !ok {
			continue
		}
		g.State.Containers[id] = x
		if c.Programs = x.Programs; c.Running && c.Programs == nil || c.Programs != nil && (c.Programs.More || len(c.Programs.List) > 0) { // A new program is a reason for a scan, and also a check that starts or stops to work.
			b, _ := json.Marshal(c.Programs)
			c.Hash = common.HashOf(c.Hash + string(b))
		}
	}
}
