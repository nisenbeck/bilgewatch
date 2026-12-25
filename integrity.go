package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// This file looks for files that an attacker changed or added: programs of the system that are different from their
// package, and programs in a container that are not in its image.

const (
	maxChanged     = 200              // Files in one result
	maxLooked      = 5000             // Files in a container that the proxy examines
	containerCheck = 50 * time.Minute // The local agent works each minute, and this check reads the disk.
	dpkgWorks      = 5 * time.Minute
	maxAge         = 48 * time.Hour // After this time, the agent does not send an old result again.
	notReadable    = "not readable"
)

// ---- Files of the packages ----

type integrity struct {
	Files   int           `json:"files"` // The number of files with the correct checksum
	Changed []changedFile `json:"changed"`
	More    bool          `json:"more,omitempty"`
	Unread  []string      `json:"unread,omitempty"` // The agent must not read these programs.
}

type changedFile struct {
	Path    string `json:"path"`
	Package string `json:"package"`
}

var (
	systemFile = regexp.MustCompile(`^(usr/)?(s?bin|lib|lib32|lib64|libx32|libexec)/`)
	library    = regexp.MustCompile(`\.(so|ko)(\.|$)`)
)

// cleanPath keeps a strange name visible. If the server refused it, an attacker could hide with such a name.
func cleanPath(s string) string {
	return cutText(strings.ToValidUTF8(controlChar.ReplaceAllString(s, "?"), "?"), 300)
}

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
func checkSystem(ctx context.Context, root string) *integrity {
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
	out := &integrity{Changed: []changedFile{}}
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
				if len(out.Unread) < maxChanged {
					out.Unread = append(out.Unread, cleanPath("/"+name))
				}
				continue
			}
			if len(out.Changed) >= maxChanged {
				out.More = true
				continue
			}
			out.Changed = append(out.Changed, changedFile{cleanPath("/" + name), cleanPath(pkg)})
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

// systemFiles does the check each day. If files are different, it looks again each hour, so a correction is soon visible.
func (g *agent) systemFiles(ctx context.Context) *integrity {
	last := g.state.System
	wait := resend
	if last != nil && len(last.Changed) > 0 {
		wait = containerCheck
	}
	if last == nil || g.again || older(g.state.SystemAt, wait) {
		if x := checkSystem(ctx, g.root); x != nil {
			// A changed file stays in the result if the agent cannot read it anymore.
			for i := 0; last != nil && i < len(last.Changed) && len(x.Changed) < maxChanged; i++ {
				if f := last.Changed[i]; slices.Contains(x.Unread, f.Path) {
					x.Changed = append(x.Changed, f)
				}
			}
			g.state.System, g.state.SystemAt = x, now()
		}
	}
	if older(g.state.SystemAt, maxAge) {
		return nil // The server then shows that the check does not work.
	}
	return g.state.System
}

func (x *integrity) check() error {
	if x == nil {
		return nil
	}
	if x.Files < 0 || len(x.Changed) > maxChanged || len(x.Unread) > maxChanged {
		return errors.New("the result for the system files is not valid")
	}
	for _, f := range x.Changed {
		if !goodDir(f.Path) || f.Path[0] != '/' || !goodDir(f.Package) {
			return errors.New("a system file is not valid")
		}
	}
	for _, p := range x.Unread {
		if !goodDir(p) {
			return errors.New("a system file is not valid")
		}
	}
	return nil
}

// ---- Programs in containers ----

type containerPrograms struct {
	List []containerProgram `json:"list"`
	More bool               `json:"more,omitempty"` // The container has too many changes to examine all.
}

type containerProgram struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Changed bool   `json:"changed,omitempty"` // The image has a file with this name, but a different one.
}

type checkedContainer struct {
	Time     int64              `json:"time"` // The last try
	Good     int64              `json:"good,omitempty"`
	Programs *containerPrograms `json:"programs"`
}

// servePrograms sends only the programs that are not in the image. The other changed files stay in the proxy, because
// their names can tell something about the data.
func servePrograms(w http.ResponseWriter, r *http.Request, d *Docker, id string) {
	out, err := d.slow().newPrograms(r.Context(), id)
	if errors.Is(err, errNotFound) {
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

type fileChange struct {
	Path string
	Kind int // 0: changed, 1: added, 2: deleted
}

type fileChanges []fileChange

const maxChanges = 200000

var errManyChanges = errors.New("the container has too many changed files")

// read stops at the limit. A container could make millions of files to fill the memory of the proxy.
func (l *fileChanges) read(r io.Reader) error {
	part := &io.LimitedReader{R: r, N: 100 << 20}
	d := json.NewDecoder(part)
	t, err := d.Token()
	if t == nil && err == nil { // Docker sends "null" if there are no changes.
		return nil
	}
	for err == nil && d.More() {
		var x fileChange
		if len(*l) >= maxChanges {
			return errManyChanges
		}
		if err = d.Decode(&x); err == nil {
			*l = append(*l, x)
		}
	}
	if err != nil && part.N <= 0 {
		return errManyChanges
	}
	return err // Also if Docker stops in the middle.
}

func (d *Docker) newPrograms(ctx context.Context, id string) (*containerPrograms, error) {
	c, err := d.Inspect(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &containerPrograms{List: []containerProgram{}}
	changes := fileChanges{}
	if err := d.get(ctx, "/containers/"+id+"/changes", nil, &changes); errors.Is(err, errManyChanges) {
		out.More = true
	} else if err != nil {
		return nil, err
	}
	folders := map[string]bool{}
	for _, x := range changes {
		folders[path.Dir(x.Path)] = true
	}
	n := 0
	for _, x := range changes {
		// Docker makes an empty file for each mounted file, but the call for its data gives the mounted one.
		if x.Kind == 2 || folders[x.Path] || slices.ContainsFunc(c.Mounts, func(m containerMount) bool {
			return x.Path == m.Destination || strings.HasPrefix(x.Path, strings.TrimSuffix(m.Destination, "/")+"/")
		}) {
			continue
		}
		if strings.ContainsRune(x.Path, utf8.RuneError) {
			out.More = true // The name is not valid UTF-8. JSON changes it, so nobody can ask Docker for this file.
			continue
		}
		if n++; n > maxLooked || len(out.List) >= maxChanged {
			out.More = true
			break
		}
		mode, size, err := d.stat(ctx, id, x.Path)
		if errors.Is(err, errNotFound) {
			continue // The container deleted it after the first call.
		} else if err != nil {
			return nil, err
		}
		if mode.IsRegular() && mode&0o111 != 0 {
			out.List = append(out.List, containerProgram{cleanPath(x.Path), size, x.Kind == 0})
		}
	}
	slices.SortFunc(out.List, func(a, b containerProgram) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// stat asks only for the mode and the size. The method GET would send the file.
func (d *Docker) stat(ctx context.Context, id, name string) (mode os.FileMode, size int64, err error) {
	req, err := http.NewRequestWithContext(ctx, "HEAD", d.base+"/containers/"+id+"/archive?"+url.Values{"path": {name}}.Encode(), nil)
	if err != nil {
		return 0, 0, err
	}
	r, err := d.cl.Do(req)
	if err != nil {
		return 0, 0, err
	}
	r.Body.Close()
	if r.StatusCode == 404 {
		return 0, 0, errNotFound
	}
	if r.StatusCode != 200 {
		return 0, 0, errors.New("docker API archive: " + r.Status)
	}
	b, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Docker-Container-Path-Stat"))
	var st struct {
		Size int64       `json:"size"`
		Mode os.FileMode `json:"mode"`
	}
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	return st.Mode, st.Size, err
}

// lookIntoContainers adds the new programs to each container that runs.
func (g *agent) lookIntoContainers(ctx context.Context, d *Docker, inv *inventory) {
	last := g.state.Containers
	g.state.Containers = map[string]checkedContainer{}
	for i := range inv.Containers {
		c := &inv.Containers[i]
		id := c.Inspect.ID
		x, ok := last[id]
		if c.Running && (!ok || g.again || older(x.Time, containerCheck)) {
			var p containerPrograms
			if err := d.slow().get(ctx, "/containers/"+id+"/changes", nil, &p); err == nil {
				x.Programs, x.Good = &p, now()
			} else if !errors.Is(err, errNotFound) {
				log.Printf("programs of the container %s: %v", c.Name, err)
			}
			if x.Time, ok = now(), true; older(x.Good, maxAge) {
				x.Programs = nil // The server then shows that the check does not work.
			}
		}
		if !ok {
			continue
		}
		g.state.Containers[id] = x
		if c.Programs = x.Programs; c.Running && c.Programs == nil || c.Programs != nil && (c.Programs.More || len(c.Programs.List) > 0) { // A new program is a reason for a scan, and also a check that starts or stops to work.
			b, _ := json.Marshal(c.Programs)
			c.Hash = hashOf(c.Hash + string(b))
		}
	}
}

func (p *containerPrograms) check() error {
	if p == nil {
		return nil
	}
	if len(p.List) > maxChanged {
		return errors.New("too many programs in a container")
	}
	for _, x := range p.List {
		if !goodDir(x.Path) || x.Path[0] != '/' || x.Size < 0 {
			return errors.New("a program in a container is not valid")
		}
	}
	return nil
}
