package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func osReport(ps ...rPackage) *Report {
	return &Report{Results: []rResult{{Class: "os-pkgs", Type: "debian", Packages: ps}}}
}

func debPkg(name, version, class string) rPackage {
	p := rPackage{ID: name + "@" + version, Name: name, Version: version}
	p.Repository.Class = class
	return p
}

func TestVendorProducts(t *testing.T) {
	for _, x := range []struct {
		name, version string
		want          int
	}{
		{"nginx", "1.31.7-1~trixie", 1}, {"nginx", "1.27.0-2~jammy", 1}, {"nginx", "1.26.3-3+deb13u12", 0}, {"nginx", "1.24.0-2ubuntu7.5", 0}, {"nginx", "1.28.0-1~bpo13+1", 0},
		{"postgresql-18", "18.6-1.pgdg13+2", 1}, {"postgresql-17", "17.12-0+deb13u1", 0}, {"postgresql-client-18", "18.6-1.pgdg13+2", 0},
		{"mariadb-server", "1:11.4.2+maria~ubu2404", 1}, {"mariadb-server", "1:11.8.9+ds-0+deb13u1", 0},
		{"docker-ce", "5:28.0.1-1~debian.13~trixie", 2}, {"docker.io", "26.1.5+dfsg1-9+deb13u1+b1", 0}, {"nodejs", "24.22.1-1nodesource1", 1}, {"nodejs", "20.19.2+dfsg-1", 0},
	} {
		if n := len(vendorProducts(debPkg(x.name, x.version, ""))); n != x.want {
			t.Errorf("%s %s: %d", x.name, x.version, n)
		}
	}
}

func TestNextFix(t *testing.T) {
	for _, x := range [][3]string{{"1.31.7", "1.30.7, 1.31.9", "1.31.9"}, {"18.6", "14.25, 16.16, 18.7", "18.7"}, {"1.27.0", "1.31.9, 1.30.7", "1.30.7"}, {"2.4.0", "2.2.0", ""}, {"1.0", "", ""}} {
		if got := nextFix(x[0], x[1]); got != x[2] {
			t.Errorf("%v: %q", x, got)
		}
	}
}

func TestNotChecked(t *testing.T) {
	rep := osReport(debPkg("nginx", "1.31.7-1~trixie", "third-party"), debPkg("nginx-module-xslt", "1.31.7-1~trixie", "third-party"), debPkg("tool", "1.0", "third-party"), debPkg("curl", "8.0", "official"), debPkg("check-mk-agent", "2.0.0p8-1", "official"))
	if got := strings.Join(notChecked(rep, true), ","); got != "check-mk-agent 2.0.0p8-1,tool 1.0" {
		t.Error(got)
	}
	if got := strings.Join(notChecked(rep, false), ","); got != "check-mk-agent 2.0.0p8-1,nginx 1.31.7-1~trixie,nginx-module-xslt 1.31.7-1~trixie,tool 1.0" {
		t.Error(got)
	}
}

func TestMatchVendor(t *testing.T) {
	a, _ := testApp(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	program := func(s string) {
		if err := os.WriteFile(filepath.Join(bin, "grype"), []byte("#!/bin/sh\n"+s), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	program(`grep -q "cpe:2.3:a:f5:nginx:1.31.7:" "${1#sbom:}" || exit 1
cat > "$5" <<'X'
{"matches":[{"vulnerability":{"id":"CVE-2026-1","severity":"Critical","fix":{"versions":["1.30.7","1.31.9"],"state":"fixed"}},"artifact":{"name":"nginx","version":"1.31.7"}},
{"vulnerability":{"id":"CVE-2017-8806","severity":"Medium","fix":{"versions":[],"state":"unknown"}},"artifact":{"name":"nginx","version":"1.31.7"}}]}
X`)
	rep := osReport(debPkg("nginx", "1.31.7-1~trixie", "third-party"), debPkg("curl", "8.0", "official"))
	if err := a.matchVendor(t.Context(), t.TempDir(), rep); err != nil {
		t.Fatal(err)
	}
	n := normalize(rep, "")
	if len(n.Findings) != 1 {
		t.Fatal(n.Findings)
	}
	// It looks like each other package of the system. Thus the filters and the limits for a host also apply.
	if f := n.Findings[0]; f.Pkg != "nginx" || f.Eco != "debian" || f.Location != "" || f.Fixed != "1.31.9" || f.Installed != "1.31.7-1~trixie" || f.Sev != sevCritical || !n.Rules["CVE-2026-1"].Weak {
		t.Fatalf("%+v", f)
	}
	program("exit 1")
	if err := a.matchVendor(t.Context(), t.TempDir(), osReport(debPkg("curl", "8.0", "official"))); err != nil {
		t.Error("Grype started without a package from a maker", err)
	}
	if err := a.matchVendor(t.Context(), t.TempDir(), rep); err == nil {
		t.Error("an error of Grype must stop the scan, or the earlier findings close")
	}
}

func TestAgentBehind(t *testing.T) {
	for v, want := range map[string]bool{agentVersion(): false, "3-aaaaaaaa-bbbbbbbb": true, "3-aaaaaaaa-bbbbbbbb-0": true, "3-aaaaaaaa-bbbbbbbb-99": false, "2-aaaaaaaa-bbbbbbbb": false, "": false} {
		if agentBehind(v) != want {
			t.Error(v)
		}
	}
}

// agentCode is the hash of the files with the code of the agent. If this test fails, you changed one of them:
// 1. If the servers must get the change, add 1 to agentRevision.
// 2. Then put the new hash here.
const agentCode = "4c0806b3b804fece"

func TestAgentRevision(t *testing.T) {
	all := ""
	for _, f := range []string{"agent.go", "docker.go", "updates.go", "programs.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all += string(b)
	}
	if h := hashOf(all)[:16]; h != agentCode {
		t.Errorf("the code of the agent is different. Read the comment of agentCode. New hash: %s", h)
	}
}
