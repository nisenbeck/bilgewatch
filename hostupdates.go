package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// This file has the part of the server. The agent makes the list of updates, see updates.go.

// good tells if the list is complete, so that a missing package really has no update.
func (l *updateList) good() bool {
	return l != nil && l.Error == "" && time.Since(time.Unix(l.Time, 0)) <= oldLists
}

// limitFixes removes the fixed version from a vulnerability of the host if no update has it. Trivy only knows that
// the distribution has a fix. A package from an older release never gets it, and a new fix comes some hours later.
func (l *updateList) limitFixes(rep *Report) {
	if !l.good() {
		return
	}
	versions := map[string]string{}
	for _, u := range l.Items {
		name, _, _ := strings.Cut(u.Name, ":")
		versions[name] = u.Version
	}
	epoch := func(v string) string {
		if e, _, ok := strings.Cut(v, ":"); ok {
			return e
		}
		return "0"
	}
	for i := range rep.Results {
		if rep.Results[i].Class != "os-pkgs" {
			continue
		}
		for j := range rep.Results[i].Vulns {
			v := &rep.Results[i].Vulns[j]
			// The next kernel is a package with a new name, so the list never has an update for this one.
			if v.FixedVersion == "" || kernelRelease.MatchString(v.PkgName) {
				continue
			}
			// The fixed version is the one of the source package. Some binary packages have a different epoch.
			if u := versions[v.PkgName]; u == "" || epoch(u) == epoch(v.FixedVersion) && compareDeb(u, v.FixedVersion) < 0 {
				v.FixedVersion, v.Status = "", "fixed in "+v.FixedVersion+", not in the package sources" // See noSource.
			}
		}
	}
}

// For example "6.12.122+deb13-cloud-amd64": the version, and the type of the kernel.
var kernelName = regexp.MustCompile(`^(\d\S*?)-([a-z][a-z0-9-]*)$`)

// newerKernel returns the newest installed kernel if it does not run yet. The host needs a restart to use it.
// Without a kernel package, for example in a container, or with a different type of kernel, there is no result.
func newerKernel(rep agentReport) string {
	runs := kernelName.FindStringSubmatch(rep.Kernel)
	if runs == nil {
		return ""
	}
	newest, version := "", runs[1]
	stanzas(bytes.NewReader(rep.Files["var/lib/dpkg/status"]), func(f map[string]string) {
		name, ok := strings.CutPrefix(f["Package"], "linux-image-")
		m := kernelName.FindStringSubmatch(strings.TrimPrefix(name, "unsigned-"))
		if ok && m != nil && m[2] == runs[2] && strings.HasSuffix(f["Status"], " installed") && compareDeb(m[1], version) > 0 {
			newest, version = m[0], m[1]
		}
	})
	return newest
}

// ---- API ----

// hostUpdates is a small file for each host. A full report is large, and the pages need this data for all hosts.
type hostUpdates struct {
	Token     string      `json:"token"`
	Kernel    string      `json:"kernel"`
	NewKernel string      `json:"new_kernel"`
	List      *updateList `json:"list"`
	Programs  []program   `json:"programs"`
}

func (a *App) updatesFile(id int64) string { return filepath.Join(a.hostDir(id), "updates.json") }

func (a *App) keepUpdates(id int64, rep agentReport) error {
	return writePrivate(a.updatesFile(id), hostUpdates{rep.Token, rep.Kernel, newerKernel(rep), rep.Updates, rep.Programs})
}

func (a *App) getUpdates(http.ResponseWriter, *http.Request) (any, error) {
	hs, err := rows(a.db, `SELECT h.id,h.name,h.version NOT LIKE ?||'-%' old_agent,h.last_report,h.last_report<unixepoch()-?*3600 silent,t.id target_id FROM (SELECT id,name,version,last_report FROM hosts WHERE state='active' UNION ALL SELECT 0,?,?||'-',unixepoch()) h
		LEFT JOIN targets t ON t.host_id=h.id AND t.kind='host' AND t.present=1 ORDER BY h.id>0,h.name`, agentProtocol, silentHours, a.cfg.HostLabel, agentProtocol)
	if err != nil {
		return nil, err
	}
	for _, h := range hs {
		id, u := h["id"].(int64), hostUpdates{}
		if b, err := os.ReadFile(a.updatesFile(id)); err == nil {
			err = json.Unmarshal(b, &u)
			if err != nil || !a.ownFile(id, u.Token) { // One bad file must not stop the page for the other hosts.
				u = hostUpdates{}
			}
		}
		h["list"], h["kernel"], h["new_kernel"], h["programs"] = u.List, u.Kernel, u.NewKernel, u.Programs
		h["old_list"] = u.List != nil && time.Since(time.Unix(u.List.Time, 0)) > oldLists
	}
	return hs, nil
}
