package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/common"
)

func TestCompareDeb(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.10", "1.9", 1}, {"1.0~rc1", "1.0", -1}, {"1.0", "1.0-1", -1}, {"1:0.1", "2.0", 1}, {"1.0+b1", "1.0", 1},
		{"3.5.1-1+deb13u1", "3.5.1-1", 1}, {"3.5.1-1~deb13u1", "3.5.1-1", -1}, {"1.0a", "1.0+", -1}, {"1.01", "1.1", 0}, {"2.0-1ubuntu1.10", "2.0-1ubuntu1.9", 1},
		{"1.0~~", "1.0~", -1}, {"5:28.0.1-1~debian.13~trixie", "5:29.1.3-1~debian.13~trixie", -1}, {"1.2-3-4", "1.2-3-5", -1}, {"1.0-0", "1.0", 0},
	} {
		if x, y := CompareDeb(c.a, c.b), CompareDeb(c.b, c.a); x != c.want || y != -c.want {
			t.Errorf("%s %s: %d %d, want %d", c.a, c.b, x, y, c.want)
		}
	}
}

func TestFindUpdates(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pkg := func(name, arch, version string, more ...string) string {
		return "Package: " + name + "\nArchitecture: " + arch + "\n" + strings.Join(more, "") + "Description: " + strings.Repeat("x", 300<<10) + "\nVersion: " + version + "\n\n"
	}
	ok, hold := "Status: install ok installed\n", "Status: hold ok installed\n"
	status := []byte(pkg("curl", "amd64", "1.0", ok) + pkg("same", "amd64", "1.0", ok) + pkg("kept", "amd64", "1.0", hold) + pkg("rule", "all", "1.0", ok) + pkg("gone", "amd64", "1.0", "Status: deinstall ok config-files\n") +
		pkg("port", "amd64", "2.0~bpo1", ok) + pkg("libc", "amd64", "1.0", ok) + pkg("libc", "i386", "1.0", ok) + pkg("slow", "amd64", "1.0", ok) + pkg("local", "amd64", "9.0", ok) + pkg("libssl1.1", "amd64", "1.1.1w", ok) + pkg("rspamd", "amd64", "4.3", ok) + pkg("nginx", "amd64", "1.26", ok) + pkg("tool", "amd64", "1.0", ok) + pkg("linux-image-6.12.1", "amd64", "6.12.1", ok, "Source: linux-signed-amd64 (6.12.1+1)\n"))
	g := &Agent{Root: root}
	if l := g.updates(status); l != nil {
		t.Fatal("a system without lists has a result", l)
	}
	lists := "var/lib/apt/lists/x_dists_"
	write(lists+"trixie_InRelease", "Label: Debian\nSuite: stable\nSHA256:\nNotAutomatic: yes\n")
	write(lists+"trixie_main_binary-amd64_Packages", pkg("curl", "amd64", "1.1")+pkg("same", "amd64", "1.0")+pkg("kept", "amd64", "1.1")+pkg("rule", "amd64", "1.1")+pkg("gone", "amd64", "1.1")+
		pkg("port", "amd64", "1.0")+pkg("libc", "amd64", "1.0")+pkg("slow", "amd64", "1.1", "Phased-Update-Percentage: 20\n")+pkg("local", "amd64", "1.0"))
	write(lists+"trixie_main_binary-i386_Packages", pkg("libc", "i386", "1.1"))
	write(lists+"trixie-backports_InRelease", "Suite: stable-backports\nNotAutomatic: yes\nButAutomaticUpgrades: yes\n")
	write(lists+"trixie-backports_main_binary-amd64_Packages", pkg("curl", "amd64", "3.0")+pkg("same", "amd64", "3.0")+pkg("port", "amd64", "2.0~bpo2"))
	write(lists+"experimental_InRelease", "NotAutomatic: yes\n")
	write(lists+"experimental_main_binary-amd64_Packages", pkg("local", "amd64", "10"))
	write(lists+"trixie-security_InRelease", "Label: Debian-Security\nSuite: stable-security\n")
	write(lists+"trixie-security_main_binary-amd64_Packages", pkg("curl", "amd64", "1.0+deb13u1")+pkg("same", "amd64", "0.9"))
	// A maker can have a package with the name of a Debian package. "tool" is only there, but in a newer version.
	write(lists+"rspamd_InRelease", "Origin: rspamd\n")
	write(lists+"rspamd_main_binary-amd64_Packages", pkg("rspamd", "amd64", "4.3")+pkg("nginx", "amd64", "0.9")+pkg("tool", "amd64", "0.9"))
	write(lists+"old_InRelease", "Origin: Debian Backports\n")
	write(lists+"old_main_binary-amd64_Packages", pkg("rspamd", "amd64", "3.0")+pkg("nginx", "amd64", "1.26"))
	write("etc/apt/preferences.d/a.pref", "Package: ru*\nPin: version 1.0\nPin-Priority: 1001\n\nPackage: *\nPin: origin other.example.org\nPin-Priority: 1\n")
	write("etc/apt/preferences.d/a.dpkg-old", "Package: curl\n")
	l := g.updates(status)
	b, _ := json.Marshal(l.Items)
	want := `[{"name":"curl","installed":"1.0","version":"1.1","security":true,"held":false},{"name":"kept","installed":"1.0","version":"1.1","security":false,"held":true},` +
		`{"name":"libc:i386","installed":"1.0","version":"1.1","security":false,"held":false},{"name":"port","installed":"2.0~bpo1","version":"2.0~bpo2","security":false,"held":false},{"name":"rule","installed":"1.0","version":"1.1","security":false,"held":true}]`
	if string(b) != want || l.Error != "" || time.Since(time.Unix(l.Time, 0)) > time.Minute {
		t.Fatalf("%s\n%s %v", b, l.Error, l.Time)
	}
	if len(l.Orphans) != 1 || l.Orphans[0] != (Orphan{"libssl1.1", "1.1.1w"}) {
		t.Fatal(l.Orphans)
	}
	n := len(l.Items)
	if l = g.updates(status); strings.Join(l.Foreign, ",") != "rspamd,tool" { // The second time, it is from the memory.
		t.Fatal(l.Foreign)
	}
	if l.check(); len(l.Items) != n || len(l.Orphans) != 1 || len(l.Foreign) != 2 {
		t.Fatal("the check removes good entries", l)
	}
	// A new version comes with the next report, and a file that is not readable is an error and not "no updates".
	write(lists+"trixie-security_main_binary-amd64_Packages", pkg("curl", "amd64", "1.2"))
	if l := g.updates(status); l.Items[0].Version != "1.2" {
		t.Fatal(l.Items[0])
	}
	// Each "apt-get update" fails: the folder is new, but the files of the sources are old.
	write(lists+"trixie_InRelease", "Label: Debian\nSuite: stable\nDate: "+time.Now().Add(-9*24*time.Hour).UTC().Format(time.RFC1123)+"\n")
	for range 2 {
		if l := g.updates(status); l.Good() || time.Since(time.Unix(l.Time, 0)) > 10*24*time.Hour {
			t.Fatal(l.Time)
		}
	}
	write(lists+"other_main_binary-amd64_Packages.lz4", "x")
	if l := g.updates(status); !strings.Contains(l.Error, ".lz4") || len(l.Items) > 0 {
		t.Fatal(l)
	}
}

func TestRepositories(t *testing.T) {
	d := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	files := []string{
		write("deb.debian.org_debian_dists_trixie_updates_InRelease", "Label: Debian\nDate: Fri, 25 Dec 2026 02:29:30 UTC\nValid-Until: Fri, 01 Jan 2027 02:29:30 UTC\n"),
		write("deb.debian.org_debian_dists_trixie_updates_Release", "Label: twice\n"), write("deb.debian.org_debian_dists_trixie_updates_main_binary-amd64_Packages", ""),
		write("apt.example.org_secret-key_x_Release", "Origin: Example\nSuite: stable\n"),
	}
	l := repositories(files, time.Now().Unix())
	if len(l) != 2 || l[0].Late || time.Since(time.Unix(l[0].Seen, 0)) > time.Minute {
		t.Fatalf("%+v", l)
	}
	l[0].Seen, l[1].Seen = 0, 0
	if s := fmt.Sprint(l); s != "[{deb.debian.org trixie/updates Debian 1798165770 1798770570 0 false false} {apt.example.org stable Example 0 0 0 false true}]" {
		t.Error(s)
	}
	// Two days later, apt tried it again, but the file is the same.
	l = repositories(files, time.Now().Add(48*time.Hour).Unix())
	u := &UpdateList{Time: common.Now(), Sources: l}
	if len(u.Late(true)) != 2 || u.Good() {
		t.Errorf("%+v", l)
	}
	if u.Sources[0].Late = false; !u.Good() || len(u.Late(true)) != 1 {
		t.Error("a source of a maker says nothing about the packages of the distribution")
	}
	u.Sources[1].Late = false
	if d := repositories([]string{write("_repo_dists_s_Release", "Origin: Debian\n")}, time.Now().Add(99*time.Hour).Unix()); len(d) != 1 || d[0].Late {
		t.Errorf("a source on a disk: %+v", d)
	}
	if !u.Good() {
		t.Error("the list is good")
	}
	u.Sources[0].Label = "a\x1b[2J" + strings.Repeat("x", 500)
	if u.check(); len(u.Sources[0].Label) > 110 || common.ControlChar.MatchString(u.Sources[0].Label) {
		t.Errorf("%q", u.Sources[0].Label)
	}
}
