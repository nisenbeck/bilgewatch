package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

func TestOldResults(t *testing.T) {
	g := &Agent{Run: scan.Runner{DockerHost: "tcp://127.0.0.1:1"}, Root: t.TempDir()}
	old := time.Now().Add(-90 * 24 * time.Hour).Unix()
	g.State.System, g.State.SystemAt, g.State.Signs, g.State.SignsAt = &Integrity{Files: 1}, old, []Sign{}, old
	if g.SystemFiles(t.Context()) != nil || g.hostSigns(t.Context()) != nil {
		t.Error("the agent sends a result from 90 days ago as a new one")
	}
	if g.State.SignsTry == 0 {
		t.Error("the agent repeats the check each minute")
	}
	inv := &docker.Inventory{Containers: []docker.ContainerInfo{{Name: "web", Running: true}}}
	inv.Containers[0].Inspect.ID = "c1"
	g.State.Containers = map[string]CheckedContainer{"c1": {Good: old, Programs: &docker.Programs{}}}
	g.lookIntoContainers(t.Context(), docker.New("tcp://127.0.0.1:1"), inv)
	if inv.Containers[0].Programs != nil {
		t.Error("an old result of a container")
	}
	if dpkgBusy(time.Now().Add(time.Hour)) || !dpkgBusy(time.Now()) {
		t.Error("a time in the future stops the check")
	}
}

func TestShowWritesNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := (&Agent{}).Save(); err != nil {
		t.Error(err)
	}
	if l, _ := os.ReadDir("."); len(l) != 0 {
		t.Error("root writes into the folder of the user:", l)
	}
}

// The results are from the real apt.
func TestPins(t *testing.T) {
	debian := aptSource{prio: 500, site: "deb.debian.org", component: "main", head: map[string]string{"Origin": "Debian", "Label": "Debian", "Suite": "stable", "Codename": "trixie"}}
	security := aptSource{prio: 500, site: "deb.debian.org", component: "main", head: map[string]string{"Origin": "Debian", "Label": "Debian-Security", "Suite": "stable-security"}}
	for _, c := range []struct{ rules, name, want string }{
		{"", "a", "3"},
		{"Package: *\nPin: release l=Debian-Security\nPin-Priority: -1\n", "a", "2"},
		{"Package: *\nPin: release n=trixie\nPin-Priority: 50\n\nPackage: *\nPin: release l=Debian-Security\nPin-Priority: -1\n", "a", "1"},
		{"Package: a*\nPin: version 1*\nPin-Priority: 1001\n", "a", "1"},
		{"Package: a*\nPin: version 1*\nPin-Priority: 1001\n", "b", "3"},
		// A special rule is for a version, and not for a source: here also for the version that only a forbidden source has.
		{"Package: *\nPin: release l=Debian-Security\nPin-Priority: -1\n\nPackage: /^lib.*/\nPin: origin \"deb.debian.org\"\nPin-Priority: 600\n", "libx", "3"},
		// A priority below 0 blocks a version. The case is not important.
		{"Package: a\nPin: release a=*\nPin-Priority: -10\n", "a", "1"}, {"Package: a\nPin: release *\nPin-Priority: -1\n", "a", "1"},
		{"Package: a\nPin: release o=*\nPin-Priority: -1\n", "a", "1"}, {"Package: a\nPin: release o=debian\nPin-Priority: -1\n", "a", "1"},
		{"Package: src:a\nPin: release o=Debian\nPin-Priority: -1\n", "a", "1"}, {"Package: src:b\nPin: release o=Debian\nPin-Priority: -1\n", "a", "3"},
		{"Package: *\nPin: release o=Debian\nPin-Priority: never\n", "a", "1"},
		{"Package: a\nPin: release o=Debian\nPin-Priority: never\n", "a", "3"}, {"Package: A\nPin: release o=Debian\nPin-Priority: -1\n", "a", "3"},
		{"Package: *\nPin: release a=now\nPin-Priority: 990\n", "a", "1"}, {"Package: *\nPin: release *\nPin-Priority: 50\n", "a", "3"},
	} {
		f := filepath.Join(t.TempDir(), "x.pref")
		os.WriteFile(f, []byte(c.rules), 0o600)
		pins := readPins([]string{f})
		p := &installedPkg{version: "1", offers: map[string]*offer{}}
		add := func(s aptSource, version string, prio int) {
			rule, n := packagePrio(pins, s, c.name, c.name, version, prio)
			p.add(version, rule, n)
		}
		add(installedSource, "1", sourcePrio(pins, installedSource))
		add(debian, "2", sourcePrio(pins, debian))
		add(security, "3", sourcePrio(pins, security))
		if got := p.best(); got != c.want {
			t.Errorf("%q for %s: %s, want %s", c.rules, c.name, got, c.want)
		}
	}
}

func TestWrongClock(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).Unix()
	if !older(future, time.Hour) || !older(0, time.Hour) || older(common.Now(), time.Hour) {
		t.Error("a time in the future stops a check")
	}
}
