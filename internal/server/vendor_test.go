package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/scan"
)

func osReport(ps ...scan.Package) *scan.Report {
	return &scan.Report{Results: []scan.Result{{Class: "os-pkgs", Type: "debian", Packages: ps}}}
}

func debPkg(name, version, class string) scan.Package {
	p := scan.Package{ID: name + "@" + version, Name: name, Version: version}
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
		{"python-3.14", "3.14.11-0", 1}, {"python3.13", "3.13.5-2", 0}, {"libpython-3.14", "3.14.11-0", 0}, {"nodejs-26", "26.15.1-1", 1}, {"postgresql-18", "18.7-4+dhi", 1}, {"postgresql-18", "18.7-4", 0}, {"redis-8.8-server", "8.8.6-0", 1}, {"influxdb", "1.11.8-2", 0},
		{"php7.4-common", "1:7.4.33-14+ubuntu22.04.1+deb.sury.org+1", 1}, {"php8.3-common", "8.3.14-1+0~20241121.57+debian12~1.gbp1e8ff5", 1}, {"php8.4-common", "8.4.29-1~deb13u1", 0}, {"php7.4-fpm", "7.4.33-14+ubuntu22.04.1+deb.sury.org+1", 0},
		{"apache2-bin", "2.4.62-1+ubuntu22.04.1+deb.sury.org+1", 1}, {"apache2-bin", "2.4.65-1~deb13u1", 0}, {"mysql-community-server", "8.0.36-1ubuntu22.04", 1}, {"mysql-server-8.0", "8.0.41-0ubuntu0.22.04.1", 0},
		{"redis-server", "6:7.2.4-1rl1~jammy1", 1}, {"redis-server", "5:7.0.15-1~deb12u5", 0}, {"haproxy", "3.0.8-1~bpo12+1", 0}, {"grafana", "11.2.0", 1}, {"gitlab-ce", "16.8.0-ce.0", 1},
	} {
		if n := len(vendorProducts(debPkg(x.name, x.version, ""), "debian")); n != x.want {
			t.Errorf("%s %s: %d", x.name, x.version, n)
		}
	}
}

// The agent knows the source of a package. Then the version is not important.
func TestVendorBySource(t *testing.T) {
	if len(vendorProducts(debPkg("haproxy", "3.0.8-1~bpo12+1", "third-party"), "debian")) != 1 || vendorProducts(debPkg("curl", "8.0", "third-party"), "debian") != nil {
		t.Error("the source does not decide")
	}
	if vendorProducts(debPkg("grafana", "9.2.10-18.el9_4", ""), "rocky") != nil || vendorProducts(debPkg("docker-ce", "28.0.1-1.el9", ""), "rocky") == nil {
		t.Error("Rocky Linux has data for its own package")
	}
	rep := osReport(debPkg("php7.4-common", "7.4.33-14+ubuntu22.04.1+deb.sury.org+1", "third-party"), debPkg("php7.4-fpm", "7.4.33-14+ubuntu22.04.1+deb.sury.org+1", "third-party"), debPkg("php-redis", "6.1.0-1+ubuntu22.04.1+deb.sury.org+1", "third-party"))
	if got := strings.Join(notChecked(rep, true), ","); got != "php-redis 6.1.0-1+ubuntu22.04.1+deb.sury.org+1" {
		t.Error(got)
	}
	if s := nameSeries.FindStringSubmatch("php7.4-common"); s == nil || s[1] != "7.4" {
		t.Error(s)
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

func TestHardenedImages(t *testing.T) {
	rep := osReport(debPkg("openssl", "3.5.10-1~deb13u1+dhi1", "official"), debPkg("python-3.14", "3.14.11-0", "official"), debPkg("libpython-3.14", "3.14.11-0", "official"), debPkg("caddy", "2.11.9-10", "official"))
	if got := strings.Join(notChecked(rep, true), ","); got != "caddy 2.11.9-10" {
		t.Error(got)
	}
	// Without a rebuilt package, it is a usual Debian system. There, such a version is from Debian.
	if got := notChecked(osReport(debPkg("hello", "2.10-3", "official")), true); got != nil {
		t.Error(got)
	}
}

func TestDropWrongData(t *testing.T) {
	rep := osReport(debPkg("influxdb", "1.11.8-2", "official"), debPkg("curl", "8.0", "official"))
	rep.Results[0].Vulns = []scan.Vuln{{VulnerabilityID: "CVE-2022-36640", PkgName: "influxdb"}, {VulnerabilityID: "CVE-2026-1", PkgName: "curl"}}
	dropWrongData(rep)
	if v := rep.Results[0].Vulns; len(v) != 1 || v[0].PkgName != "curl" {
		t.Error(v)
	}
	if got := strings.Join(notChecked(rep, true), ","); got != "influxdb 1.11.8-2" {
		t.Error(got)
	}
	mail := osReport(debPkg("rspamd", "4.3.2-1~7198a00~bookworm", "official"), debPkg("curl", "8.0", "official"))
	mail.Results[0].Vulns = []scan.Vuln{{PkgName: "rspamd"}, {PkgName: "curl"}}
	markForeign((*agent.UpdateList)(nil), mail)
	markForeign(&agent.UpdateList{Foreign: []string{"rspamd:amd64"}}, mail)
	if dropWrongData(mail); len(mail.Results[0].Vulns) != 1 || strings.Join(notChecked(mail, true), ",") != "rspamd 4.3.2-1~7198a00~bookworm" {
		t.Error(mail.Results[0].Vulns, notChecked(mail, true))
	}
	old := osReport(debPkg("influxdb", "1.6.7~rc0-1+b5", "official"))
	old.Results[0].Vulns = []scan.Vuln{{PkgName: "influxdb"}}
	if dropWrongData(old); len(old.Results[0].Vulns) != 1 || notChecked(old, true) != nil {
		t.Error("the package of Debian has good data")
	}
}

func TestMatchVendor(t *testing.T) {
	a, _ := testApp(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	program := func(s string) {
		if err := os.WriteFile(filepath.Join(bin, "grype"), []byte("#!/bin/sh\n[ \"$1\" = db ] && exit 0\n"+s), 0o700); err != nil {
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
	// The fix is only in a later series, so this image does not get it with an update.
	program(`cat > "$5" <<'X'
{"matches":[{"vulnerability":{"id":"CVE-2026-2","severity":"Medium","fix":{"versions":["3.16.0"],"state":"fixed"}},"artifact":{"name":"python-3.14","version":"3.14.11"}},
{"vulnerability":{"id":"CVE-2026-3","severity":"Medium","fix":{"versions":["3.13.20","3.14.12"],"state":"fixed"}},"artifact":{"name":"python-3.14","version":"3.14.11"}}]}
X`)
	py := osReport(debPkg("python-3.14", "3.14.11-0", "official"))
	if err := a.matchVendor(t.Context(), t.TempDir(), py); err != nil {
		t.Fatal(err)
	}
	if v := py.Results[0].Vulns; len(v) != 2 || v[0].FixedVersion != "" || v[0].Status != "fixed in 3.16.0, not in the series 3.14" || v[1].FixedVersion != "3.14.12" {
		t.Errorf("%+v", v)
	}
	program("exit 1")
	if err := a.matchVendor(t.Context(), t.TempDir(), osReport(debPkg("curl", "8.0", "official"))); err != nil {
		t.Error("Grype started without a package from a maker", err)
	}
	if err := a.matchVendor(t.Context(), t.TempDir(), rep); err == nil {
		t.Error("an error of Grype must stop the scan, or the earlier findings close")
	}
}
