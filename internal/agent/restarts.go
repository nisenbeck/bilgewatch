package agent

import (
	"bufio"
	"debug/elf"
	"errors"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"bilgewatch/internal/common"
)

// This file finds services that started before an update of their program or of a library. They still use the old version.
// Only root can see which files a process uses. For this reason, the check compares times that each user can read: systemd
// makes a link when a service starts, and dpkg writes the list of a package when it installs the package.

const (
	unitLinks   = "run/systemd/units"
	maxRestarts = 300
	maxPackages = 20   // For one service
	maxLibs     = 5000 // Also names that do not exist
	maxNeeds    = 500
	maxDynamic  = 1 << 20
	maxELFRead  = 16 << 20

	restartCheck = 10 * time.Minute
)

type Restarts struct {
	Old     []OldService `json:"old"`
	Unknown []string     `json:"unknown,omitempty"` // The check did not find the program of these services.
}

type OldService struct {
	Unit     string   `json:"unit"`
	Packages []string `json:"packages"` // Newer than the start of the service
}

var (
	unitSetting = regexp.MustCompile(`^\s*(ExecStart|Type)\s*=\s*(.*?)\s*$`)
	// The service is a different program that these programs start.
	starter     = regexp.MustCompile(`^((ba|da|)sh|env|nice|ionice|chrt|taskset|numactl|setpriv|setsid|runuser|su|sudo|flock|timeout|stdbuf|chroot|unshare|nsenter|start-stop-daemon|systemd-run|systemd-inhibit)$`)
	unitFolders = []string{"etc/systemd/system", "run/systemd/system", "run/systemd/generator", "run/systemd/generator.late", "usr/local/lib/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"}
)

func (r *Restarts) check() error {
	if r == nil {
		return nil
	}
	if len(r.Old) > maxRestarts || len(r.Unknown) > maxRestarts {
		return errors.New("too many services")
	}
	good := func(u string) bool { return u != "" && unitName.MatchString(u) }
	for _, s := range r.Old {
		if !good(s.Unit) || len(s.Packages) == 0 || len(s.Packages) > maxPackages || slices.ContainsFunc(s.Packages, func(p string) bool { return !packageName.MatchString(p) }) {
			return errors.New("a service is not valid")
		}
	}
	if slices.ContainsFunc(r.Unknown, func(u string) bool { return !good(u) }) {
		return errors.New("a service is not valid")
	}
	return nil
}

// unitStarts returns the start time of each service that runs.
func unitStarts(root string) (map[string]time.Time, error) {
	es, err := os.ReadDir(filepath.Join(root, unitLinks))
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, e := range es {
		unit, ok := strings.CutPrefix(e.Name(), "invocation:")
		// The session of a user is not a service of the server.
		if !ok || !strings.HasSuffix(unit, ".service") || strings.HasPrefix(unit, "user@") || !unitName.MatchString(unit) {
			continue
		}
		if st, err := e.Info(); err == nil { // A service can end at each moment.
			out[unit] = st.ModTime()
		}
	}
	if len(out) == 0 {
		return nil, errors.New("systemd shows no services")
	}
	return out, nil
}

// unitProgram returns the program of a service. kind is the type of the service.
func unitProgram(root, unit string) (program, kind string) {
	names := []string{unit}
	if name, _, ok := strings.Cut(unit, "@"); ok {
		names = append(names, name+"@.service")
	}
	files := []string{}
	for _, n := range names {
		for _, d := range unitFolders {
			if p := filepath.Join(root, d, n); len(files) == 0 {
				if _, err := os.Stat(p); err == nil {
					files = append(files, p)
				}
			}
		}
	}
	if len(files) == 0 {
		return "", ""
	}
	if m := postgresql.FindStringSubmatch(unit); m != nil { // Its unit starts a script.
		return "/usr/lib/postgresql/" + m[1] + "/bin/postgres", ""
	}
	for _, n := range names {
		for _, d := range unitFolders {
			more, _ := filepath.Glob(filepath.Join(root, d, n+".d", "*.conf"))
			files = append(files, more...)
		}
	}
	readable := true
	for _, f := range files {
		for _, l := range commandLines(f, func(name string) string {
			b, err := os.ReadFile(name)
			readable = readable && err == nil
			return string(b)
		}) {
			if m := unitSetting.FindStringSubmatch(l); m != nil && m[1] == "Type" {
				kind = m[2]
			} else if m != nil { // An empty value removes the earlier one.
				program, _, _ = strings.Cut(strings.TrimLeft(m[2], "-@:+!|"), " ")
			}
		}
	}
	program = strings.Trim(program, `"'`)
	if !readable || strings.ContainsAny(program, "%$") {
		return "", kind
	}
	return program, kind
}

// inUsr gives one name to a file: /bin, /sbin and /lib are links to the folders in /usr.
func inUsr(p string) string {
	p = path.Clean(p)
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return p
}

type elfFile struct {
	needs, dirs []string
	class       elf.Class
	machine     elf.Machine
}

type libraries struct {
	root string
	dirs []string
	seen map[string]*elfFile // nil: not a program or a library
}

// real follows the links of a file. In the container, a link such as /bin/x would lead to the files of the container.
func (l *libraries) real(name string) string {
	for range 10 {
		to, err := os.Readlink(filepath.Join(l.root, name))
		if err != nil {
			break
		}
		if !path.IsAbs(to) {
			to = path.Join(path.Dir(name), to)
		}
		name = inUsr(to)
	}
	return name
}

// openFile opens only a regular file. The program of a service can belong to a user, and a pipe would block the agent.
func (l *libraries) openFile(name string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(l.root, l.real(name)), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// limitedFile stops a file that wants to fill the memory. A usual file needs much less, because the code does not read
// the program itself.
type limitedFile struct {
	f    *os.File
	left int
}

func (r *limitedFile) ReadAt(b []byte, at int64) (int, error) {
	if r.left -= len(b); r.left < 0 {
		return 0, errors.New("the file is too large")
	}
	return r.f.ReadAt(b, at)
}

// open reads which libraries a file needs. A damaged file must not stop the agent.
func (l *libraries) open(name string) (lib *elfFile) {
	if x, ok := l.seen[name]; ok || len(l.seen) >= maxLibs {
		return x
	}
	l.seen[name] = nil
	defer func() {
		if recover() != nil {
			lib = nil
		}
	}()
	file, err := l.openFile(name)
	if err != nil {
		return nil
	}
	defer file.Close()
	f, err := elf.NewFile(&limitedFile{file, maxELFRead})
	if err != nil {
		return nil
	}
	lib = &elfFile{class: f.Class, machine: f.Machine}
	if !lib.read(f, path.Dir(name)) {
		return nil
	}
	l.seen[name] = lib
	return lib
}

// read is in place of the functions of debug/elf. These make a copy of a name for each entry, without a limit.
func (x *elfFile) read(f *elf.File, dir string) bool {
	dyn := f.SectionByType(elf.SHT_DYNAMIC)
	if dyn == nil {
		return true // A static program needs no library.
	}
	if dyn.Size > maxDynamic || int(dyn.Link) >= len(f.Sections) {
		return false
	}
	b, err := dyn.Data()
	if err != nil {
		return false
	}
	names, size := f.Sections[dyn.Link], 8
	if f.Class == elf.ELFCLASS64 {
		size = 16
	}
	for ; len(b) >= size; b = b[size:] {
		tag, at := uint64(0), uint64(0)
		if size == 16 {
			tag, at = f.ByteOrder.Uint64(b), f.ByteOrder.Uint64(b[8:])
		} else {
			tag, at = uint64(f.ByteOrder.Uint32(b)), uint64(f.ByteOrder.Uint32(b[4:]))
		}
		t := elf.DynTag(tag)
		if tag == uint64(elf.DT_NULL) {
			break
		}
		if t != elf.DT_NEEDED && t != elf.DT_RUNPATH && t != elf.DT_RPATH {
			continue
		}
		text := make([]byte, min(4096, names.Size-min(at, names.Size)))
		if _, err := names.ReadAt(text, int64(at)); err != nil {
			return false
		}
		value, _, ok := strings.Cut(string(text), "\x00")
		if !ok {
			return false
		}
		if t == elf.DT_NEEDED {
			x.needs = append(x.needs, value)
		} else {
			for _, d := range strings.Split(value, ":") {
				if d = strings.NewReplacer("$ORIGIN", dir, "${ORIGIN}", dir).Replace(d); path.IsAbs(d) {
					x.dirs = append(x.dirs, d)
				}
			}
		}
		if len(x.needs) > maxNeeds || len(x.dirs) > maxNeeds {
			return false
		}
	}
	return true
}

// program has the files that a service uses.
type program struct {
	files map[string]bool
	part  bool // Some libraries are not known.
}

// add puts a file and all libraries that it needs into the list. It returns false if the file is not a program.
func (l *libraries) add(name string, to *program) bool {
	name = inUsr(name)
	if to.files[name] {
		return true
	}
	lib := l.open(name)
	if lib == nil {
		return false
	}
	// The link and the file can be from different packages, for example python3 and python3.13.
	to.files[name], to.files[l.real(name)] = true, true
	for _, n := range lib.needs {
		found := false
		for _, d := range slices.Concat(lib.dirs, l.dirs) {
			p := inUsr(path.Join(d, n))
			if x := l.open(p); x != nil && x.class == lib.class && x.machine == lib.machine {
				found = l.add(p, to)
				break
			}
		}
		to.part = to.part || !found
	}
	return true
}

// program returns the files of a program. For a script, these are the script and its interpreter.
func (l *libraries) program(name string, forks bool) *program {
	if name == "" || starter.MatchString(path.Base(name)) {
		return nil
	}
	if !path.IsAbs(name) {
		for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"} {
			if _, err := os.Lstat(filepath.Join(l.root, d, name)); err == nil {
				name = path.Join(d, name)
				break
			}
		}
	}
	out := &program{files: map[string]bool{}}
	if l.add(name, out) {
		return out
	}
	f, err := l.openFile(inUsr(name))
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, 256)
	n, _ := f.Read(b)
	first, _, _ := strings.Cut(string(b[:n]), "\n")
	args := strings.Fields(strings.TrimPrefix(first, "#!"))
	if !strings.HasPrefix(first, "#!") || len(args) == 0 || forks {
		return nil // A script that ends after the start is not the service.
	}
	if path.Base(args[0]) == "env" && len(args) > 1 {
		args[0] = path.Join("/usr/bin", args[1])
	}
	if out.files[inUsr(name)] = true; starter.MatchString(path.Base(args[0])) || !l.add(args[0], out) {
		return nil
	}
	return out
}

type installed struct {
	name string
	at   time.Time
}

// packagesOf finds the package of each file, and the time of its last installation. newest is the last time for all packages.
func packagesOf(root string, files map[string]bool) (out map[string]installed, newest time.Time, err error) {
	lists, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/info/*.list"))
	if len(lists) == 0 {
		return nil, newest, errors.New("there are no lists of dpkg")
	}
	out = map[string]installed{}
	for _, l := range lists {
		f, err := os.Open(l)
		if err != nil {
			return nil, newest, err
		}
		st, err := f.Stat()
		if err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
		name, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(l), ".list"), ":")
		s := bufio.NewScanner(f)
		for err == nil && s.Scan() {
			if p := inUsr(s.Text()); files[p] && packageName.MatchString(name) {
				out[p] = installed{name, st.ModTime()}
			}
		}
		f.Close()
		if err := errors.Join(err, s.Err()); err != nil {
			return nil, newest, err
		}
	}
	return out, newest, nil
}

func findRestarts(root string, starts map[string]time.Time) (*Restarts, error) {
	l := &libraries{root: root, dirs: []string{"/usr/local/lib"}, seen: map[string]*elfFile{}}
	more, _ := filepath.Glob(filepath.Join(root, "usr/lib/*-linux-*"))
	for _, d := range more {
		l.dirs = append(l.dirs, inRoot(root, d))
	}
	l.dirs = append(l.dirs, "/usr/lib", "/usr/lib64")
	out, all, uses := &Restarts{Old: []OldService{}}, map[string]bool{}, map[string]*program{}
	units := []string{}
	for u := range starts {
		units = append(units, u)
	}
	slices.Sort(units)
	for _, u := range units {
		name, kind := unitProgram(root, u)
		if kind == "oneshot" || path.Base(name) == "snap" { // snapd starts the services of a snap again by itself.
			continue
		}
		if uses[u] = l.program(name, kind == "forking"); uses[u] == nil {
			uses[u] = &program{part: true}
		}
		for f := range uses[u].files {
			all[f] = true
		}
	}
	owners, newest, err := packagesOf(root, all)
	if err != nil {
		return nil, err
	}
	for _, u := range units {
		if uses[u] == nil {
			continue
		}
		s := OldService{Unit: u}
		for f := range uses[u].files {
			if p, ok := owners[f]; ok && p.at.After(starts[u]) && !slices.Contains(s.Packages, p.name) {
				s.Packages = append(s.Packages, p.name)
			}
		}
		slices.Sort(s.Packages)
		s.Packages = s.Packages[:min(len(s.Packages), maxPackages)]
		if len(s.Packages) > 0 && len(out.Old) < maxRestarts {
			out.Old = append(out.Old, s)
		} else if uses[u].part && newest.After(starts[u]) && len(out.Unknown) < maxRestarts {
			out.Unknown = append(out.Unknown, u)
		}
	}
	return out, nil
}

// restarts returns nil if the check does not work. While dpkg works, the last result stays, because dpkg restarts many
// services itself some seconds later.
func (g *Agent) restarts() *Restarts {
	last := func() *Restarts {
		if older(g.State.RestartsAt, maxAge) {
			return nil // The server then shows that the check does not work.
		}
		return g.State.Restarts
	}
	before := dpkgTime(g.Root)
	if dpkgBusy(before) {
		return last()
	}
	// The local agent works each minute, and this check reads many files.
	if !g.Again && before.Equal(g.restartsDpkg) && !older(g.State.RestartsAt, restartCheck) {
		return last()
	}
	starts, err := unitStarts(g.Root)
	var out *Restarts
	if err == nil {
		out, err = findRestarts(g.Root, starts)
	}
	if err != nil {
		if text := err.Error(); text != g.restartsErr {
			g.restartsErr = text
			log.Printf("services that need a restart: %v", err)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil // An old Compose file, or no systemd
		}
		return last()
	}
	if !dpkgTime(g.Root).Equal(before) {
		return last()
	}
	g.restartsErr, g.restartsDpkg = "", before
	g.State.Restarts, g.State.RestartsAt = out, common.Now()
	return out
}
