package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckSystem(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	const good = "5d41402abc4b2a76b9719d911017c592" // hello
	write("usr/bin/ok", "hello", 0o755)
	write("usr/bin/bad", "evil", 0o755)
	write("usr/bin/moved", "other", 0o755)
	write("usr/sbin/login", "evil", 0o755) // The list has the name before the merge of /sbin and /usr/sbin.
	write("usr/lib/x/libpam.so.0", "evil", 0o644)
	write("usr/lib/x/data", "changed", 0o644)
	write("etc/tool.conf", "changed", 0o755)
	list := ""
	for _, n := range []string{"usr/bin/ok", "usr/bin/bad", "usr/bin/moved", "sbin/login", "usr/lib/x/libpam.so.0", "usr/lib/x/data", "etc/tool.conf", "usr/bin/missing"} {
		list += good + "  " + n + "\n"
	}
	write("var/lib/dpkg/info/tool:amd64.md5sums", list, 0o644)
	write("var/lib/dpkg/info/tool:amd64.list", "/.\n/usr/bin/ok\n/usr/bin/bad\n/sbin/login\n/usr/lib/x/libpam.so.0\n", 0o644)
	// A new package replaced the file of this one.
	write("var/lib/dpkg/info/old.md5sums", "00000000000000000000000000000000  usr/bin/ok\n", 0o644)
	write("var/lib/dpkg/info/old.list", "/.\n/usr\n", 0o644)
	write("var/lib/dpkg/diversions", "/bin/moved\n/bin/moved.real\nother\n", 0o644)
	write("var/lib/dpkg/status", "", 0o644)
	if checkSystem(t.Context(), root) != nil {
		t.Error("dpkg worked some seconds ago")
	}
	past := time.Now().Add(-time.Hour)
	for _, p := range []string{"status", "info"} {
		os.Chtimes(filepath.Join(root, "var/lib/dpkg", p), past, past)
	}
	x := checkSystem(t.Context(), root)
	if x == nil || x.Files != 1 || fmt.Sprint(x.Changed) != "[{/usr/bin/bad tool} {/sbin/login tool} {/usr/lib/x/libpam.so.0 tool}]" {
		t.Fatalf("%+v", x)
	}
	if err := x.Check(); err != nil {
		t.Error(err)
	}
	if checkSystem(t.Context(), t.TempDir()) != nil {
		t.Error("an empty result is not a good result")
	}
	for _, bad := range []ChangedFile{{"bin/x", "a"}, {"/bin/\x1b[2J", "a"}, {"", "a"}} {
		if (&Integrity{Changed: []ChangedFile{bad}}).Check() == nil {
			t.Errorf("%+v", bad)
		}
	}
}
