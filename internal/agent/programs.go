package agent

import (
	"bufio"
	"context"
	"debug/buildinfo"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/scan"
)

// Not all software on a server comes from apt. This file finds programs that somebody put into
// /usr/local, /opt or the folders of apt. The list has all of them. If the scanners know a version in /usr/local or /opt,
// the folder is also a target with its vulnerabilities.

var programDirs = []string{"/usr/local", "/opt"}

// aptDirs are only for packages. An additional program there is a manual copy or the work of an attacker. The scanners do
// not read these folders, because they would find all programs of the packages again.
var aptDirs = []string{"/usr/bin", "/usr/sbin", "/usr/games"}

const (
	maxPrograms = 1000
	maxSnaps    = 100
	maxWalk     = 300000 // Files and folders in one of the places
)

// Not each version of a snap has the quotes.
var snapVersion = regexp.MustCompile(`(?m)^version:[ \t]*['"]?([^\s'"]+)`)

// findSnaps returns the installed snaps. Each of them is also a place with something to scan. snapd keeps older
// revisions, but only "current" is in use.
func findSnaps(root string) (list []Program, dirs []string) {
	links, _ := filepath.Glob(filepath.Join(root, "snap/*/current"))
	for _, l := range links {
		x := Program{Path: "/snap/" + filepath.Base(filepath.Dir(l))}
		st, err := os.Lstat(l)
		if err != nil || len(list) >= maxSnaps || !common.GoodDir(x.Path) {
			continue
		}
		x.Time = st.ModTime().Unix()
		meta := filepath.Join(l, "meta/snap.yaml")
		if st, err := os.Lstat(meta); err == nil && st.Mode().IsRegular() && st.Size() <= 1<<20 {
			b, _ := os.ReadFile(meta)
			if m := snapVersion.FindSubmatch(b); m != nil {
				x.Version = string(m[1])
			}
		}
		if !x.good() {
			x.Version = ""
		}
		list, dirs = append(list, x), append(dirs, x.Path)
	}
	return list, dirs
}

type Program struct {
	Path string `json:"path"`
	Time int64  `json:"time"`
	// Only programs in Go have this data in a form that is easy to read.
	Module  string `json:"module,omitempty"`
	Version string `json:"version,omitempty"`
}

// appFile is a file that tells the scanners about libraries.
var appFile = regexp.MustCompile(`(\.(jar|war|ear|gemspec)|/(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|installed\.json|Gemfile\.lock|poetry\.lock|METADATA))$`)

// findPrograms returns the programs that no package owns, and the places with something to scan.
func findPrograms(root string) (list []Program, dirs []string) {
	owned := packageFiles(root)
	for _, dir := range slices.Concat(aptDirs, programDirs) {
		n, found := 0, false
		filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if n++; n > maxWalk {
				return filepath.SkipAll
			}
			if err != nil {
				return nil // The agent cannot read all folders.
			}
			rel, _ := filepath.Rel(root, p)
			name := "/" + rel
			if !d.Type().IsRegular() || owned[name] || name == agentBinary {
				return nil
			}
			found = found || appFile.MatchString(name)
			if len(list) >= maxPrograms || strings.Contains(d.Name(), ".so") || !common.GoodDir(name) {
				return nil
			}
			if st, err := d.Info(); err == nil && st.Mode()&0o111 != 0 && isELF(p) {
				x := Program{Path: name, Time: st.ModTime().Unix()}
				if b, err := buildinfo.ReadFile(p); err == nil {
					if x.Module = b.Main.Path; b.Main.Version != "(devel)" {
						x.Version = b.Main.Version
					}
				}
				if !x.good() {
					x.Module, x.Version = "", ""
				}
				list, found = append(list, x), true
			}
			return nil
		})
		if found && !slices.Contains(aptDirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	// dpkg moves new files into place while it works. Then the lists from before are too old.
	if len(list) > 0 && dpkgBusy(dpkgTime(root)) {
		owned = packageFiles(root)
		list = slices.DeleteFunc(list, func(x Program) bool { return owned[x.Path] || strings.Contains(filepath.Base(x.Path), ".dpkg-") })
	}
	return list, dirs
}

func (x Program) good() bool {
	return common.GoodDir(x.Path) && x.Path[0] == '/' && len(x.Module) <= 300 && len(x.Version) <= 100 && !common.ControlChar.MatchString(x.Module+x.Version)
}

func checkPrograms(l []Program) error {
	if len(l) > maxPrograms {
		return errors.New("too many programs")
	}
	for _, x := range l {
		if !x.good() {
			return errors.New("a program is not valid")
		}
	}
	return nil
}

func isELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4)
	_, err = io.ReadFull(f, b)
	return err == nil && string(b) == "\x7fELF"
}

// packageFiles returns the files in these places that dpkg installed.
func packageFiles(root string) map[string]bool {
	out := map[string]bool{}
	lists, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/info/*.list"))
	lists = append(lists, filepath.Join(root, "var/lib/dpkg/diversions")) // The new names of files that dpkg-divert moved.
	for _, l := range lists {
		f, err := os.Open(l)
		if err != nil {
			continue
		}
		for s := bufio.NewScanner(f); s.Scan(); {
			name := s.Text()
			if strings.HasPrefix(name, "/bin/") || strings.HasPrefix(name, "/sbin/") {
				name = "/usr" + name // /bin is a link to /usr/bin, but some packages still use the old name.
			}
			for _, d := range slices.Concat(aptDirs, programDirs) {
				if strings.HasPrefix(name, d+"/") {
					out[name] = true
				}
			}
		}
		f.Close()
	}
	return out
}

// lookForPrograms reads the disk not more than one time in an hour: the local agent works each minute.
func (g *Agent) lookForPrograms() {
	if g.Again || time.Since(g.looked) > time.Hour {
		g.programs, g.places = nil, nil
		// Without the lists of dpkg, each program would look like a program without a package.
		if st, err := os.Stat(filepath.Join(g.Root, DpkgStatus)); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			g.programs, g.places = findSnaps(g.Root)
			list, dirs := findPrograms(g.Root)
			g.programs = append(g.programs, list[:min(len(list), maxPrograms-len(g.programs))]...)
			g.places = append(g.places, dirs...)
		}
		g.looked = time.Now()
	}
}

// listProgramDir reads one of the places. It looks for programs and libraries, but not for secrets.
func (g *Agent) listProgramDir(ctx context.Context, tmp, dir string) (rep ImageReport, err error) {
	list, full, programs := filepath.Join(tmp, "list.json"), filepath.Join(tmp, "syft.json"), filepath.Join(tmp, "programs.json")
	own, _ := filepath.Rel("/usr/local", agentBinary) // The agent is not a part of the result.
	if err := g.Run.Trivy(ctx, tmp, []string{"rootfs", "--quiet", "--disable-telemetry", "--skip-version-check", "--timeout", "30m", "--pkg-types", "library", "--skip-files", filepath.Join(dir, own), "--format", "cyclonedx", "--output", list, dir}); err != nil {
		return rep, err
	}
	if err := g.Run.Tool(ctx, tmp, "syft", "scan", "dir:"+dir, "--exclude", "./"+own, "--override-default-catalogers", scan.SyftCatalogers, "--select-catalogers", "-file", "--output", "json="+full); err != nil {
		return rep, err
	}
	if err := scan.KeepBinaries(full, programs, ""); err != nil {
		return rep, err
	}
	if rep.List, err = os.ReadFile(list); err != nil {
		return rep, err
	}
	rep.Programs, err = os.ReadFile(programs)
	return rep, err
}
