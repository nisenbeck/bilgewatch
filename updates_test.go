package main

import (
	"encoding/json"
	"fmt"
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
		pkg("port", "amd64", "2.0~bpo1", ok) + pkg("libc", "amd64", "1.0", ok) + pkg("libc", "i386", "1.0", ok) + pkg("slow", "amd64", "1.0", ok) + pkg("local", "amd64", "9.0", ok) + pkg("libssl1.1", "amd64", "1.1.1w", ok) + pkg("rspamd", "amd64", "4.3", ok) + pkg("nginx", "amd64", "1.26", ok) + pkg("tool", "amd64", "1.0", ok) + pkg("linux-image-6.12.1", "amd64", "6.12.1", ok, "Source: linux-signed-amd64 (6.12.1+1)\n"))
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
	if len(l.Orphans) != 1 || l.Orphans[0] != (orphan{"libssl1.1", "1.1.1w"}) {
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
		if l := g.updates(status); l.good() || time.Since(time.Unix(l.Time, 0)) > 10*24*time.Hour {
			t.Fatal(l.Time)
		}
	}
	write(lists+"other_main_binary-amd64_Packages.lz4", "x")
	if l := g.updates(status); !strings.Contains(l.Error, ".lz4") || len(l.Items) > 0 {
		t.Fatal(l)
	}
}

func TestLimitFixes(t *testing.T) {
	vuln := func(pkg, fixed string) rVuln { return rVuln{PkgName: pkg, FixedVersion: fixed, Status: "fixed"} }
	get := func(l *updateList) (out []string) {
		rep := &Report{Results: []rResult{{Class: "os-pkgs", Vulns: []rVuln{vuln("curl", "1.1"), vuln("curl", "1.2"), vuln("libssl1.1", "3.5.6"), vuln("other", "2:1.0"), vuln("none", ""), vuln("linux-image-6.12.121+deb13-amd64", "6.12.122-1")}}, {Class: "lang-pkgs", Vulns: []rVuln{vuln("lib", "9")}}}}
		l.limitFixes(rep)
		for _, r := range rep.Results {
			for _, v := range r.Vulns {
				out = append(out, v.FixedVersion)
			}
		}
		return out
	}
	l := &updateList{Time: now(), Items: []aptUpdate{{Name: "curl:amd64", Version: "1.1+deb13u1"}, {Name: "other", Version: "0.9"}}}
	if got := strings.Join(get(l), ","); got != "1.1,,,2:1.0,,6.12.122-1,9" {
		t.Fatal(got)
	}
	all := "1.1,1.2,3.5.6,2:1.0,,6.12.122-1,9"
	l.Time = now() - 5*86400 // Old lists prove nothing.
	if got := strings.Join(get(l), ","); got != all || strings.Join(get(nil), ",") != all {
		t.Fatal(got)
	}
	l.Orphans = []orphan{{"libssl1.1:amd64", "1.1.1w"}} // But a package that is not in them never gets an update.
	if got := strings.Join(get(l), ","); got != "1.1,1.2,,2:1.0,,6.12.122-1,9" {
		t.Fatal(got)
	}
	rep := &Report{Results: []rResult{{Class: "os-pkgs", Vulns: []rVuln{{VulnerabilityID: "CVE-1", PkgName: "libssl1.1"}, {VulnerabilityID: "CVE-1", PkgName: "host"}, {VulnerabilityID: "CVE-2", PkgName: "host"}, {VulnerabilityID: "CVE-3", PkgName: "curl"}}}}}
	l.Orphans = append(l.Orphans, orphan{"host", "1"}, orphan{"mime-support", "3"})
	if got := l.orphanNote(rep); !strings.HasPrefix(got, "2 CVEs are in packages that no package source has. ") || !strings.HasSuffix(got, "\n- host (2)\n- libssl1.1 (1)") {
		t.Fatal(got)
	}
	if (&updateList{}).orphanNote(rep) != "" || (*updateList)(nil).orphanNote(rep) != "" {
		t.Fatal("a note without a reason")
	}
	l.Error = "x"
	if got := strings.Join(get(l), ","); got != all {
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
	// A name that is not valid must not stop the reports of the host, but it must not come to the page.
	rep.Updates = &updateList{Time: now() + 9e6, Items: []aptUpdate{{Name: "x; reboot", Installed: "1", Version: "2"}}, Orphans: []orphan{{"vendor_tool", "1.0"}, {"y", "$(z)"}}}
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 200, auth...)
	if s := x.admin("GET", "/api/updates", "", 200); !strings.Contains(s, `"items":[],"orphans":[{"name":"vendor_tool","version":"1.0"}]`) || !strings.Contains(s, `"old_list":false`) {
		t.Fatal(s)
	}
}

func TestUpdatesOfBadHost(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.enroll(tokenB, "192.0.2.8", "web2")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	x.admin("PATCH", "/api/hosts/2", `{"accept":true}`, 200)
	send := func(token, ip, updates string) {
		b, _ := json.Marshal(testReport(dpkg))
		x.ingest.last = map[string]time.Time{}
		x.send("/v1/report", packed([]byte(strings.TrimSuffix(string(b), "}")+`,"updates":`+updates+"}")), 200, "Authorization", "Bearer "+token, "X-Real-IP", ip)
	}
	send(tokenA, "192.0.2.7", `{"time":1}`) // Without the lists
	send(tokenB, "192.0.2.8", `{"time":1,"items":[{"name":"curl","installed":"1","version":"2"}]}`)
	if s := x.admin("GET", "/api/updates", "", 200); strings.Contains(s, `"items":null`) || !strings.Contains(s, `"version":"2"`) {
		t.Fatal(s)
	}
	os.WriteFile(x.a.updatesFile(1), []byte("{"), 0o600)
	if s := x.admin("GET", "/api/updates", "", 200); !strings.Contains(s, `"version":"2"`) {
		t.Fatal(s)
	}
}

// The ingest is on the internet. Its files must never become data of this server, the host 0.
func TestNoLocalFilesFromIngest(t *testing.T) {
	x := hostsApp(t)
	for _, name := range []string{"report-0", "report-00", "report-000", "image-0-" + strings.Repeat("A", 26), "image-00-" + strings.Repeat("A", 26), "refused-00"} {
		b, _ := json.Marshal(testReport(dpkg))
		os.WriteFile(filepath.Join(x.a.cfg.AgentIn, name+".json"), b, 0o600)
		x.a.readSpool(x.a.cfg.AgentIn, false)
		if _, err := os.Stat(x.a.hostDir(0)); err == nil {
			t.Fatalf("%s became data of this server", name)
		}
		if es, _ := os.ReadDir(x.a.cfg.AgentIn); len(es) > 0 {
			t.Fatalf("%s stays in the folder", name)
		}
	}
}

func TestKernelSourceName(t *testing.T) {
	const kernel = "6.12.122+deb13-amd64"
	pkg := func(name, source string) string {
		return "Package: linux-image-" + name + "\nSource: " + source + "\nVersion: 1\n\n"
	}
	old := pkg("6.12.121+deb13-amd64", "linux-signed-amd64 (6.12.121+1)")
	in := old + pkg(kernel, "linux-signed-amd64 (6.12.122+1~bpo12+1)") + old
	if got, want := string(kernelSourceName([]byte(in), kernel)), old+pkg(kernel, "linux (6.12.122-1~bpo12+1)")+old; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
	if got := string(kernelSourceName([]byte(old), kernel)); got != old {
		t.Fatal(got)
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
	u := &updateList{Time: now(), Sources: l}
	if len(u.late(true)) != 2 || u.good() {
		t.Errorf("%+v", l)
	}
	if u.Sources[0].Late = false; !u.good() || len(u.late(true)) != 1 {
		t.Error("a source of a maker says nothing about the packages of the distribution")
	}
	u.Sources[1].Late = false
	if d := repositories([]string{write("_repo_dists_s_Release", "Origin: Debian\n")}, time.Now().Add(99*time.Hour).Unix()); len(d) != 1 || d[0].Late {
		t.Errorf("a source on a disk: %+v", d)
	}
	if !u.good() {
		t.Error("the list is good")
	}
	u.Sources[0].Label = "a\x1b[2J" + strings.Repeat("x", 500)
	if u.check(); len(u.Sources[0].Label) > 110 || controlChar.MatchString(u.Sources[0].Label) {
		t.Errorf("%q", u.Sources[0].Label)
	}
}
