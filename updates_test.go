package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		if x, y := compareDeb(c.a, c.b), compareDeb(c.b, c.a); x != c.want || y != -c.want {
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
		pkg("port", "amd64", "2.0~bpo1", ok) + pkg("libc", "amd64", "1.0", ok) + pkg("libc", "i386", "1.0", ok) + pkg("slow", "amd64", "1.0", ok) + pkg("local", "amd64", "9.0", ok) + pkg("libssl1.1", "amd64", "1.1.1w", ok) + pkg("linux-image-6.12.1", "amd64", "6.12.1", ok, "Source: linux-signed-amd64 (6.12.1+1)\n"))
	g := &agent{root: root}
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
	write("etc/apt/preferences.d/a.pref", "Package: ru*\nPin: version 1.0\nPin-Priority: 1001\n\nPackage: *\nPin: origin x\nPin-Priority: 1\n")
	write("etc/apt/preferences.d/a.dpkg-old", "Package: curl\n")
	l := g.updates(status)
	b, _ := json.Marshal(l.Items)
	want := `[{"name":"curl","installed":"1.0","version":"1.1","security":true,"held":false},{"name":"kept","installed":"1.0","version":"1.1","security":false,"held":true},` +
		`{"name":"libc:i386","installed":"1.0","version":"1.1","security":false,"held":false},{"name":"port","installed":"2.0~bpo1","version":"2.0~bpo2","security":false,"held":false},{"name":"rule","installed":"1.0","version":"1.1","security":false,"held":true}]`
	if string(b) != want || l.Error != "" || time.Since(time.Unix(l.Time, 0)) > time.Minute {
		t.Fatalf("%s\n%s %v", b, l.Error, l.Time)
	}
	if len(l.Orphans) != 1 || l.Orphans[0] != (orphan{"libssl1.1", "1.1.1w"}) {
		t.Fatal(l.Orphans)
	}
	if err := l.check(); err != nil {
		t.Fatal(err)
	}
	// A new version comes with the next report, and a file that is not readable is an error and not "no updates".
	write(lists+"trixie-security_main_binary-amd64_Packages", pkg("curl", "amd64", "1.2"))
	if l := g.updates(status); l.Items[0].Version != "1.2" {
		t.Fatal(l.Items[0])
	}
	write(lists+"other_main_binary-amd64_Packages.lz4", "x")
	if l := g.updates(status); !strings.Contains(l.Error, ".lz4") || len(l.Items) > 0 {
		t.Fatal(l)
	}
}

func TestLimitFixes(t *testing.T) {
	vuln := func(pkg, fixed string) rVuln { return rVuln{PkgName: pkg, FixedVersion: fixed, Status: "fixed"} }
	get := func(l *updateList) (out []string) {
		rep := &Report{Results: []rResult{{Class: "os-pkgs", Vulns: []rVuln{vuln("curl", "1.1"), vuln("curl", "1.2"), vuln("libssl1.1", "3.5.6"), vuln("other", "2:1.0"), vuln("none", "")}}, {Class: "lang-pkgs", Vulns: []rVuln{vuln("lib", "9")}}}}
		l.limitFixes(rep)
		for _, r := range rep.Results {
			for _, v := range r.Vulns {
				out = append(out, v.FixedVersion)
			}
		}
		return out
	}
	l := &updateList{Time: now(), Items: []aptUpdate{{Name: "curl:amd64", Version: "1.1+deb13u1"}, {Name: "other", Version: "0.9"}}}
	if got := strings.Join(get(l), ","); got != "1.1,,,2:1.0,,9" {
		t.Fatal(got)
	}
	all := "1.1,1.2,3.5.6,2:1.0,,9"
	l.Time = now() - 5*86400 // Old lists prove nothing.
	if got := strings.Join(get(l), ","); got != all || strings.Join(get(nil), ",") != all {
		t.Fatal(got)
	}
}

func TestNewerKernel(t *testing.T) {
	pkg := func(names ...string) (s string) {
		for _, n := range names {
			state := "install ok installed"
			if name, gone := strings.CutPrefix(n, "gone:"); gone {
				n, state = name, "deinstall ok config-files"
			}
			s += "Package: linux-image-" + n + "\nStatus: " + state + "\n\n"
		}
		return s
	}
	for _, c := range []struct{ runs, status, want string }{
		{"6.12.117+deb13-amd64", pkg("6.12.122+deb13-amd64", "6.12.117+deb13-amd64", "6.12.121+deb13-amd64", "amd64"), "6.12.122+deb13-amd64"},
		{"6.12.122+deb13-amd64", pkg("6.12.122+deb13-amd64", "6.12.117+deb13-amd64"), ""},
		{"6.12.99+deb13-amd64", pkg("6.12.99+deb13-amd64", "gone:6.12.122+deb13-amd64"), ""},
		{"6.12.117+deb13-cloud-amd64", pkg("6.12.122+deb13-amd64"), ""},
		{"6.1.0-9-amd64", pkg("6.1.0-10-amd64"), "6.1.0-10-amd64"},
		{"6.8.0-90-generic", pkg("unsigned-6.17.0-5-generic", "generic-hwe-24.04"), "6.17.0-5-generic"},
		{"6.1.0-0.deb11.21-amd64", pkg("6.1.0-0.deb11.25-amd64"), "6.1.0-0.deb11.25-amd64"},
		{"6.12.1", pkg("6.12.122+deb13-amd64"), ""}, {"", "", ""},
	} {
		if got := newerKernel(agentReport{Kernel: c.runs, Files: map[string][]byte{"var/lib/dpkg/status": []byte(c.status)}}); got != c.want {
			t.Errorf("%s: %q, want %q", c.runs, got, c.want)
		}
	}
}

func TestUpdatesFromHost(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	auth := []string{"Authorization", "Bearer " + tokenA, "X-Real-IP", "192.0.2.7"}
	rep := testReport(dpkg)
	rep.Updates = &updateList{Time: now(), Items: []aptUpdate{{Name: "openssl", Installed: "3.5.1", Version: "3.5.2", Security: true}}}
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 200, auth...)
	if s := x.admin("GET", "/api/updates", "", 200); strings.Contains(s, "web1") {
		t.Fatal("a host without a decision is visible", s)
	}
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	if s := x.admin("GET", "/api/updates", "", 200); !strings.Contains(s, `"version":"3.5.2"`) || !strings.Contains(s, `"list":null`) {
		t.Fatal(s)
	}
	rep.Updates.Items[0].Name = "x; reboot"
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 400, auth...)
}
