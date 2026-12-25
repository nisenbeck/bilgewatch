package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFindPrograms(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	const elf = "\x7fELF..."
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if _, dirs := findPrograms(root); dirs != nil {
		t.Error("an empty system:", dirs)
	}
	write("var/lib/dpkg/info/chrome.list", "/.\n/opt\n/opt/chrome\n/opt/chrome/chrome\n", 0o600)
	write("opt/chrome/chrome", elf, 0o700)
	write("var/lib/dpkg/info/tools.list", "/bin/ls\n/usr/sbin/sshd\n/usr/bin/moved\n", 0o600)
	write("var/lib/dpkg/diversions", "/usr/bin/moved\n/usr/bin/moved.distrib\nother\n", 0o600)
	for _, f := range []string{"bin/ls", "sbin/sshd", "bin/moved", "bin/moved.distrib"} {
		write("usr/"+f, elf, 0o700)
	}
	write("usr/bin/miner", elf, 0o700) // No package has it.
	write("usr/local/bin/tool", elf, 0o700)
	write("usr/local/bin/gotool", string(b), 0o700)
	write("usr/local/bin/script", "#!/bin/sh", 0o700)
	write("usr/local/lib/libx.so.1", elf, 0o700)
	write("usr/local/share/data", elf, 0o600)
	write("usr/local/bin/bad\nname", elf, 0o700)
	write(agentBinary, elf, 0o700)
	os.Symlink("tool", filepath.Join(root, "usr/local/bin/link"))
	list, dirs := findPrograms(root)
	if len(list) != 3 || list[0].Path != "/usr/bin/miner" || list[1].Path != "/usr/local/bin/gotool" || list[1].Module == "" || list[2].Path != "/usr/local/bin/tool" || list[2].Time == 0 {
		t.Errorf("%+v", list)
	}
	if !slices.Equal(dirs, []string{"/usr/local"}) || checkPrograms(list) != nil {
		t.Error(dirs)
	}
	write("opt/app/node_modules/x/package.json", "{}", 0o600)
	if _, dirs = findPrograms(root); !slices.Equal(dirs, programDirs) {
		t.Error("an application without a program:", dirs)
	}
	for _, x := range []Program{{Path: "relative"}, {}, {Path: "/a\u202eb"}, {Path: "/a", Module: "x\n"}, {Path: "/a", Version: strings.Repeat("1", 101)}} {
		if checkPrograms([]Program{x}) == nil {
			t.Errorf("not refused: %+v", x)
		}
	}
	if checkPrograms(make([]Program, maxPrograms+1)) == nil {
		t.Error("too many programs are not refused")
	}
}

func TestProgramPlaces(t *testing.T) {
	g := &Agent{dirs: []string{"app", "/opt"}, places: programDirs}
	if d := g.allDirs(); !slices.Equal(d, []string{"app", "/opt", "/usr/local"}) || len(g.dirs) != 2 {
		t.Error(d)
	}
	none := []byte(`{"components":[],"artifacts":[]}`)
	if !(ImageReport{List: none, Programs: none}).empty() || (ImageReport{List: none, Programs: []byte(`{"artifacts":[{"name":"nginx"}]}`)}).empty() {
		t.Error("a folder without known contents")
	}
	one, _ := contentHash("/opt", ImageReport{List: none, Programs: []byte(`{"artifacts":[{"name":"nginx","version":"1"}]}`)})
	two, _ := contentHash("/opt", ImageReport{List: none, Programs: []byte(`{"artifacts":[{"name":"nginx","version":"2"}]}`)})
	if one == two {
		t.Error("a new version of a program has the same hash")
	}
}

func TestFindSnaps(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"lxd/38": "name: lxd\nversion: 5.21.4-9eb1368\n", "lxd/37": "version: '5.0'\n", "core22/3177": "version: '20261106'\n", "broken/1": ""} {
		d := filepath.Join(root, "snap", name, "meta")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, "snap.yaml"), []byte(text), 0o644)
	}
	for name, revision := range map[string]string{"lxd": "38", "core22": "3177", "broken": "1"} {
		os.Symlink(revision, filepath.Join(root, "snap", name, "current"))
	}
	os.MkdirAll(filepath.Join(root, "snap/bin"), 0o755)
	list, dirs := findSnaps(root)
	got := ""
	for _, x := range list {
		got += x.Path + " " + x.Version + ","
	}
	if got != "/snap/broken ,/snap/core22 20261106,/snap/lxd 5.21.4-9eb1368," || len(dirs) != 3 || checkPrograms(list) != nil {
		t.Error(got, dirs)
	}
}

// During an update, dpkg has new files on the disk that are not from an attacker.
func TestProgramsDuringUpdate(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "var/lib/dpkg/info"), 0o755)
	os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	for _, f := range []string{"curl.dpkg-new", "miner"} {
		if err := os.WriteFile(filepath.Join(root, "usr/bin", f), []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if list, _ := findPrograms(root); len(list) != 1 || list[0].Path != "/usr/bin/miner" {
		t.Errorf("%+v", list)
	}
}

// The administrator must see all that leaves the server.
func TestShowPrograms(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"etc/os-release": "ID=debian\n", "etc/debian_version": "13.8\n", DpkgStatus: "Package: a\nStatus: install ok installed\nVersion: 1\n", "usr/local/bin/tool": "\x7fELF..."} {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var out strings.Builder
	if err := (&Agent{Root: root, Docker: root + "/none"}).show(t.Context(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Program without a package: /usr/local/bin/tool\n") {
		t.Error(out.String())
	}
}
