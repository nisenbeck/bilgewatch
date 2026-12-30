package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// smallELF makes a library for x86-64 that has only the names of the libraries it needs.
func smallELF(needs ...string) string {
	le := func(size int, v uint64) string {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte(v >> (8 * i))
		}
		return string(b)
	}
	names, dyn := "\x00", ""
	for _, n := range needs {
		dyn += le(8, 1) + le(8, uint64(len(names)))
		names += n + "\x00"
	}
	dyn += le(16, 0)
	section := func(kind, offset, size, link, entry int) string {
		return le(4, 0) + le(4, uint64(kind)) + le(16, 0) + le(8, uint64(offset)) + le(8, uint64(size)) + le(4, uint64(link)) + le(4, 0) + le(8, 1) + le(8, uint64(entry))
	}
	at := 64 + len(names) + len(dyn)
	head := "\x7fELF\x02\x01\x01" + le(9, 0) + le(2, 3) + le(2, 62) + le(4, 1) + le(16, 0) + le(8, uint64(at)) + le(4, 0) + le(2, 64) + le(4, 0) + le(2, 64) + le(2, 3) + le(2, 1)
	return head + names + dyn + section(0, 0, 0, 0, 0) + section(3, 64, len(names), 0, 0) + section(6, 64+len(names), len(dyn), 1, 16)
}

func TestRestarts(t *testing.T) {
	root, start := t.TempDir(), time.Now().Add(-10*time.Hour)
	const lib = "usr/lib/x86_64-linux-gnu/"
	writeFiles(t, root, map[string]string{
		"usr/sbin/a": smallELF("liba.so.1"), lib + "liba.so.1": smallELF("libb.so.1"), lib + "libb.so.1": smallELF("liba.so.1"), // The libraries need each other.
		"usr/bin/python3": smallELF("libb.so.1"), "usr/bin/script": "#!/usr/bin/env python3\n", "usr/bin/static": smallELF(), "usr/bin/broken": "\x7fELF\x02\x01\x01",
		"lib/systemd/system/a.service":              "[Service]\nExecStart=-/sbin/a --x\n",
		"usr/lib/systemd/system/script.service":     "[Service]\nExecStart=script\n",
		"usr/lib/systemd/system/static@.service":    "[Service]\nExecStart=/usr/bin/static %i\n",
		"usr/lib/systemd/system/once.service":       "[Service]\nType=oneshot\nExecStart=/usr/sbin/a\n",
		"usr/lib/systemd/system/broken.service":     "[Service]\nExecStart=/usr/bin/broken\n",
		"usr/lib/systemd/system/other.service":      "[Service]\nExecStart=/usr/sbin/a\n",
		"etc/systemd/system/other.service.d/x.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/static\n",
		"var/lib/dpkg/status":                       "",
		"var/lib/dpkg/info/a.list":                  "/.\n/usr/sbin/a\n",
		"var/lib/dpkg/info/libb1:amd64.list":        "/lib/x86_64-linux-gnu/libb.so.1\n",
		"var/lib/dpkg/info/python3.list":            "/usr/bin/python3\n",
	})
	if err := os.MkdirAll(filepath.Join(root, unitLinks), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/bin/static", filepath.Join(root, "usr/sbin/linked")); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, root, map[string]string{"usr/lib/systemd/system/linked.service": "[Service]\nExecStart=/sbin/linked\n", "usr/lib/systemd/system/shell.service": "[Service]\nExecStart=/usr/bin/start\n", "usr/bin/start": "#!/bin/sh\n/usr/sbin/a\n", "usr/bin/sh": smallELF()})
	old := func(names ...string) {
		t.Helper()
		for _, n := range names {
			if err := os.Chtimes(filepath.Join(root, "var/lib/dpkg", n), start.Add(-time.Hour), start.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	starts := map[string]time.Time{}
	for _, u := range []string{"a.service", "script.service", "static@1.service", "once.service", "broken.service", "other.service", "linked.service", "shell.service", "gone.service"} {
		starts[u] = start
	}
	show := func(r *Restarts, err error) string {
		t.Helper()
		if err != nil || r.check() != nil {
			t.Fatal(err, r.check())
		}
		return fmt.Sprint(r.Old, r.Unknown)
	}
	old("info/a.list", "info/libb1:amd64.list", "info/python3.list")
	const unknown = " [broken.service gone.service shell.service]"
	if got := show(findRestarts(root, starts)); got != "[]"+unknown {
		t.Error(got)
	}
	// An update of a library is important for each program that needs it, also through a different library.
	now := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(root, "var/lib/dpkg/info/libb1:amd64.list"), now, now); err != nil {
		t.Fatal(err)
	}
	if got := show(findRestarts(root, starts)); got != "[{a.service [libb1]} {script.service [libb1]}]"+unknown {
		t.Error(got)
	}
	starts["a.service"] = time.Now()
	if got := show(findRestarts(root, starts)); got != "[{script.service [libb1]}]"+unknown {
		t.Error("a service with a new start:", got)
	}

	// Without the links, there is no result. This must not look like good services.
	old("status", "info")
	g := &Agent{Root: root}
	if r := g.restarts(); r != nil {
		t.Error(r)
	}
	for _, u := range []string{"invocation:a.service", "invocation:user@1000.service", "log-level-max:a.service"} {
		if err := os.Symlink("0123", filepath.Join(root, unitLinks, u)); err != nil {
			t.Fatal(err)
		}
	}
	if r := g.restarts(); r == nil || len(r.Old) != 0 || len(r.Unknown) != 0 {
		t.Error(r)
	}
	// While dpkg works, the last result stays.
	g.State.Restarts = &Restarts{Old: []OldService{{"x.service", []string{"x"}}}}
	if err := os.Chtimes(filepath.Join(root, "var/lib/dpkg/status"), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if r := g.restarts(); r == nil || len(r.Old) != 1 {
		t.Error(r)
	}
	if g.State.RestartsAt = time.Now().Add(-maxAge - time.Hour).Unix(); g.restarts() != nil {
		t.Error("the last result is too old")
	}
}

func TestRestartsReport(t *testing.T) {
	for _, r := range []*Restarts{{Old: []OldService{{"a b", []string{"x"}}}}, {Old: []OldService{{"a.service", nil}}}, {Old: []OldService{{"a.service", []string{"<b>"}}}}, {Unknown: []string{""}}, {Unknown: strings.Split(strings.Repeat("a ", maxRestarts+1), " ")}} {
		if r.check() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}
