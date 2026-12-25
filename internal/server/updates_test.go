package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/scan"
)

func TestLimitFixes(t *testing.T) {
	vuln := func(pkg, fixed string) scan.Vuln {
		return scan.Vuln{PkgName: pkg, FixedVersion: fixed, Status: "fixed"}
	}
	get := func(l *agent.UpdateList) (out []string) {
		rep := &scan.Report{Results: []scan.Result{{Class: "os-pkgs", Vulns: []scan.Vuln{vuln("curl", "1.1"), vuln("curl", "1.2"), vuln("libssl1.1", "3.5.6"), vuln("other", "2:1.0"), vuln("none", ""), vuln("linux-image-6.12.121+deb13-amd64", "6.12.122-1")}}, {Class: "lang-pkgs", Vulns: []scan.Vuln{vuln("lib", "9")}}}}
		limitFixes(l, rep)
		for _, r := range rep.Results {
			for _, v := range r.Vulns {
				out = append(out, v.FixedVersion)
			}
		}
		return out
	}
	l := &agent.UpdateList{Time: common.Now(), Items: []agent.AptUpdate{{Name: "curl:amd64", Version: "1.1+deb13u1"}, {Name: "other", Version: "0.9"}}}
	if got := strings.Join(get(l), ","); got != "1.1,,,2:1.0,,6.12.122-1,9" {
		t.Fatal(got)
	}
	all := "1.1,1.2,3.5.6,2:1.0,,6.12.122-1,9"
	l.Time = common.Now() - 5*86400 // Old lists prove nothing.
	if got := strings.Join(get(l), ","); got != all || strings.Join(get(nil), ",") != all {
		t.Fatal(got)
	}
	l.Orphans = []agent.Orphan{{Name: "libssl1.1:amd64", Version: "1.1.1w"}} // But a package that is not in them never gets an update.
	if got := strings.Join(get(l), ","); got != "1.1,1.2,,2:1.0,,6.12.122-1,9" {
		t.Fatal(got)
	}
	rep := &scan.Report{Results: []scan.Result{{Class: "os-pkgs", Vulns: []scan.Vuln{{VulnerabilityID: "CVE-1", PkgName: "libssl1.1"}, {VulnerabilityID: "CVE-1", PkgName: "host"}, {VulnerabilityID: "CVE-2", PkgName: "host"}, {VulnerabilityID: "CVE-3", PkgName: "curl"}}}}}
	l.Orphans = append(l.Orphans, agent.Orphan{Name: "host", Version: "1"}, agent.Orphan{Name: "mime-support", Version: "3"})
	if got := orphanNote(l, rep); !strings.HasPrefix(got, "2 CVEs are in packages that no package source has. ") || !strings.HasSuffix(got, "\n- host (2)\n- libssl1.1 (1)") {
		t.Fatal(got)
	}
	if orphanNote(&agent.UpdateList{}, rep) != "" || orphanNote((*agent.UpdateList)(nil), rep) != "" {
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
		if got := newerKernel(agent.Report{Kernel: c.runs, Files: map[string][]byte{"var/lib/dpkg/status": []byte(c.status)}}); got != c.want {
			t.Errorf("%s: %q, want %q", c.runs, got, c.want)
		}
	}
}

func TestUpdatesFromHost(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	auth := []string{"Authorization", "Bearer " + tokenA, "X-Real-IP", "192.0.2.7"}
	rep := testReport(dpkg)
	rep.Updates = &agent.UpdateList{Time: common.Now(), Items: []agent.AptUpdate{{Name: "openssl", Installed: "3.5.1", Version: "3.5.2", Security: true}}}
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", packed(rep), 200, auth...)
	if s := x.admin("GET", "/api/updates", "", 200); strings.Contains(s, "web1") {
		t.Fatal("a host without a decision is visible", s)
	}
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	if s := x.admin("GET", "/api/updates", "", 200); !strings.Contains(s, `"version":"3.5.2"`) || !strings.Contains(s, `"list":null`) {
		t.Fatal(s)
	}
	// A name that is not valid must not stop the reports of the host, but it must not come to the page.
	rep.Updates = &agent.UpdateList{Time: common.Now() + 9e6, Items: []agent.AptUpdate{{Name: "x; reboot", Installed: "1", Version: "2"}}, Orphans: []agent.Orphan{{Name: "vendor_tool", Version: "1.0"}, {Name: "y", Version: "$(z)"}}}
	x.ingest.Last = map[string]time.Time{}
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
		x.ingest.Last = map[string]time.Time{}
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
