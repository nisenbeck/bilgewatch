package main

import (
	"bufio"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Not all software on a server comes from apt. This file finds programs that somebody put into /usr/local or /opt.
// The list has all of them. If the scanners know a version, the folder is also a target with its vulnerabilities.

var programDirs = []string{"/usr/local", "/opt"}

const (
	maxPrograms = 1000
	maxWalk     = 300000 // Files and folders in one of the places
)

type program struct {
	Path string `json:"path"`
	Time int64  `json:"time"`
	// Only programs in Go have this data in a form that is easy to read.
	Module  string `json:"module,omitempty"`
	Version string `json:"version,omitempty"`
}

// appFile is a file that tells the scanners about libraries.
var appFile = regexp.MustCompile(`(\.(jar|war|ear|gemspec)|/(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|installed\.json|Gemfile\.lock|poetry\.lock|METADATA))$`)

// findPrograms returns the programs that no package owns, and the places with something to scan.
func findPrograms(root string) (list []program, dirs []string) {
	owned := packageFiles(root)
	for _, dir := range programDirs {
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
			if len(list) >= maxPrograms || strings.Contains(d.Name(), ".so") || !goodDir(name) {
				return nil
			}
			if st, err := d.Info(); err == nil && st.Mode()&0o111 != 0 && isELF(p) {
				x := program{Path: name, Time: st.ModTime().Unix()}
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
		if found {
			dirs = append(dirs, dir)
		}
	}
	return list, dirs
}

func (x program) good() bool {
	return goodDir(x.Path) && x.Path[0] == '/' && len(x.Module) <= 300 && len(x.Version) <= 100 && !controlChar.MatchString(x.Module+x.Version)
}

func checkPrograms(l []program) error {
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
	for _, l := range lists {
		f, err := os.Open(l)
		if err != nil {
			continue
		}
		for s := bufio.NewScanner(f); s.Scan(); {
			for _, d := range programDirs {
				if strings.HasPrefix(s.Text(), d+"/") {
					out[s.Text()] = true
				}
			}
		}
		f.Close()
	}
	return out
}

// lookForPrograms reads the disk not more than one time in an hour: the local agent works each minute.
func (g *agent) lookForPrograms() {
	if g.again || time.Since(g.looked) > time.Hour {
		g.programs, g.places = nil, nil
		// Without the lists of dpkg, each program would look like a program without a package.
		if st, err := os.Stat(filepath.Join(g.root, dpkgStatus)); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			g.programs, g.places = findPrograms(g.root)
		}
		g.looked = time.Now()
	}
}

// listProgramDir reads one of the places. It looks for programs and libraries, but not for secrets.
func (g *agent) listProgramDir(ctx context.Context, tmp, dir string) (rep imageReport, err error) {
	list, full, programs := filepath.Join(tmp, "list.json"), filepath.Join(tmp, "syft.json"), filepath.Join(tmp, "programs.json")
	own, _ := filepath.Rel("/usr/local", agentBinary) // The agent is not a part of the result.
	if err := g.run.runTrivy(ctx, tmp, []string{"rootfs", "--quiet", "--disable-telemetry", "--skip-version-check", "--timeout", "30m", "--pkg-types", "library", "--skip-files", filepath.Join(dir, own), "--format", "cyclonedx", "--output", list, dir}); err != nil {
		return rep, err
	}
	if err := g.run.runTool(ctx, tmp, "syft", "scan", "dir:"+dir, "--exclude", "./"+own, "--override-default-catalogers", syftCatalogers, "--select-catalogers", "-file", "--output", "json="+full); err != nil {
		return rep, err
	}
	if err := keepBinaries(full, programs, ""); err != nil {
		return rep, err
	}
	if rep.List, err = os.ReadFile(list); err != nil {
		return rep, err
	}
	rep.Programs, err = os.ReadFile(programs)
	return rep, err
}

// empty tells that the scanners know nothing in this folder. A target without contents would look safe.
func (r imageReport) empty() bool {
	var list struct{ Components []json.RawMessage }
	var programs struct{ Artifacts []json.RawMessage }
	return json.Unmarshal(r.List, &list) == nil && json.Unmarshal(r.Programs, &programs) == nil && len(list.Components)+len(programs.Artifacts) == 0
}
