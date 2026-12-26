package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/scan"
)

func TestUbuntuPro(t *testing.T) {
	esm := &agent.UpdateList{Sources: []agent.Repository{{Label: "Ubuntu"}, {Label: "UbuntuESM"}}}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, x := range []struct {
		id, version string
		list        *agent.UpdateList
		want        ubuntuSupport
	}{
		{"ubuntu", "20.04", esm, ubuntuPro}, {"ubuntu", "20.04", nil, ubuntuEnded}, {"ubuntu", "18.04", &agent.UpdateList{Sources: []agent.Repository{{Label: "Ubuntu"}}}, ubuntuEnded},
		{"ubuntu", "20.04", &agent.UpdateList{Sources: []agent.Repository{{Label: "UbuntuESMApps"}}}, ubuntuEnded},
		{"ubuntu", "24.04", esm, ubuntuUsual}, {"ubuntu", "22.04", nil, ubuntuUsual}, {"ubuntu", "21.04", esm, ubuntuUsual}, {"ubuntu", "20.10", nil, ubuntuUsual}, {"debian", "12", nil, ubuntuUsual},
	} {
		root := t.TempDir()
		rep := agent.Report{Updates: x.list, Files: map[string][]byte{"etc/os-release": []byte("NAME=\"X\"\nVERSION_ID=\"" + x.version + "\"\nID=" + x.id + "\nID_LIKE=debian\n")}}
		got, err := useUbuntuPro(root, rep, now)
		if err != nil || got != x.want {
			t.Errorf("%s %s: %v %v", x.id, x.version, got, err)
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/ubuntu-advantage/status.json")); (err == nil) != (x.want != ubuntuUsual) {
			t.Errorf("%s %s: %v", x.id, x.version, err)
		}
	}
}

func TestProFixes(t *testing.T) {
	rep := osReport(debPkg("curl", "7.68.0-1ubuntu2.25", "official"))
	rep.Results[0].Vulns = []scan.Vuln{{PkgName: "curl", FixedVersion: "7.68.0-1ubuntu2.25+esm2"}, {PkgName: "curl", FixedVersion: "7.68.0-1ubuntu2.26"}}
	dropProFixes(rep)
	if v := rep.Results[0].Vulns; v[0].FixedVersion != "" || v[0].Status != "fixed in 7.68.0-1ubuntu2.25+esm2, only with Ubuntu Pro" || v[1].FixedVersion == "" {
		t.Errorf("%+v", v)
	}
}
