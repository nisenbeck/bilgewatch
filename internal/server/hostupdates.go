package server

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

func (a *App) sourceProblems(add func(link, name, f string, args ...any)) error {
	hs, err := rows(a.db, "SELECT 0 id,? name UNION ALL SELECT id,name FROM hosts WHERE state='active'", a.cfg.HostLabel)
	for _, h := range hs {
		if l := a.readUpdates(h["id"].(int64)).List.Late(true); len(l) > 0 {
			add("#/updates", "Show the package sources", "On the host %s, these package sources of apt do not answer, so updates can be missing: %s.", h["name"], joinMax(l, 3))
		}
	}
	return err
}

// limitFixes removes the fixed version from a vulnerability of the host if no update has it. Trivy only knows that
// the distribution has a fix. A package from an older release never gets it, and a new fix comes some hours later.
// If the lists are old, only the packages without a source are sure.
func limitFixes(l *agent.UpdateList, rep *scan.Report) {
	if l == nil || l.Error != "" {
		return
	}
	versions, orphans, good := map[string]string{}, map[string]bool{}, l.Good()
	for _, o := range l.Orphans {
		name, _, _ := strings.Cut(o.Name, ":")
		orphans[name] = true
	}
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
			if v.FixedVersion == "" || kernelRelease.MatchString(v.PkgName) || !good && !orphans[v.PkgName] {
				continue
			}
			// The fixed version is the one of the source package. Some binary packages have a different epoch.
			if u := versions[v.PkgName]; u == "" || epoch(u) == epoch(v.FixedVersion) && agent.CompareDeb(u, v.FixedVersion) < 0 {
				v.FixedVersion, v.Status = "", "fixed in "+v.FixedVersion+", not in the package sources" // See noSource.
			}
		}
	}
}

// orphanNote names the packages without a source that have vulnerabilities. A server after some upgrades of its release
// can have hundreds of these findings, and the name of the source package does not show the reason.
func orphanNote(l *agent.UpdateList, rep *scan.Report) string {
	if l == nil || l.Error != "" {
		return ""
	}
	orphans, all := map[string]map[string]bool{}, map[string]bool{}
	for _, o := range l.Orphans {
		name, _, _ := strings.Cut(o.Name, ":")
		orphans[name] = map[string]bool{}
	}
	for _, res := range rep.Results {
		for _, v := range res.Vulns {
			if ids := orphans[v.PkgName]; ids != nil && res.Class == "os-pkgs" {
				ids[v.VulnerabilityID], all[v.VulnerabilityID] = true, true
			}
		}
	}
	maps.DeleteFunc(orphans, func(_ string, ids map[string]bool) bool { return len(ids) == 0 })
	if len(orphans) == 0 {
		return ""
	}
	names := slices.SortedFunc(maps.Keys(orphans), func(a, b string) int {
		return cmp.Or(len(orphans[b])-len(orphans[a]), strings.Compare(a, b))
	})
	for i, name := range names {
		names[i] = fmt.Sprintf("%s (%d)", name, len(orphans[name]))
	}
	return fmt.Sprintf("%d CVEs are in packages that no package source has. Usually these packages are from an older release, and no update corrects them. Remove each package that nothing uses.%s", len(all), itemList(names, 20))
}

// markForeign tells the scan which packages are from the source of a maker. Trivy only looks at the name of the
// maintainer in the package, and it thinks that some of them, for example rspamd, are from the distribution.
func markForeign(l *agent.UpdateList, rep *scan.Report) {
	if l == nil || len(l.Foreign) == 0 {
		return
	}
	foreign := map[string]bool{}
	for _, name := range l.Foreign {
		name, _, _ = strings.Cut(name, ":")
		foreign[name] = true
	}
	for i := range rep.Results {
		for j := range rep.Results[i].Packages {
			if p := &rep.Results[i].Packages[j]; rep.Results[i].Class == "os-pkgs" && foreign[p.Name] {
				p.Repository.Class = "third-party"
			}
		}
	}
}

// For example "6.12.122+deb13-cloud-amd64": the version, and the type of the kernel.
var kernelName = regexp.MustCompile(`^(\d\S*?)-([a-z][a-z0-9-]*)$`)

// newerKernel returns the newest installed kernel if it does not run yet. The host needs a restart to use it.
// Without a kernel package, for example in a container, or with a different type of kernel, there is no result.
func newerKernel(rep agent.Report) string {
	runs := kernelName.FindStringSubmatch(rep.Kernel)
	if runs == nil {
		return ""
	}
	newest, version := "", runs[1]
	agent.Stanzas(bytes.NewReader(rep.Files[agent.DpkgStatus]), func(f map[string]string) {
		name, ok := strings.CutPrefix(f["Package"], "linux-image-")
		m := kernelName.FindStringSubmatch(strings.TrimPrefix(name, "unsigned-"))
		if ok && m != nil && m[2] == runs[2] && strings.HasSuffix(f["Status"], " installed") && agent.CompareDeb(m[1], version) > 0 {
			newest, version = m[0], m[1]
		}
	})
	return newest
}

// ---- API ----

// hostUpdates is a small file for each host. A full report is large, and the pages need this data for all hosts.
type hostUpdates struct {
	Token     string            `json:"token"`
	Kernel    string            `json:"kernel"`
	NewKernel string            `json:"new_kernel"`
	List      *agent.UpdateList `json:"list"`
	Programs  []agent.Program   `json:"programs"`
	// The host sent a report, but it has no dpkg.
	NoPackages bool `json:"no_packages"`

	Volumes *docker.UnusedVolumes `json:"volumes"`

	Services   []agent.Service `json:"services,omitzero"`    // Missing: not examined
	ServicesAt int64           `json:"services_at,omitzero"` // The check does not work anymore, and this is the time of its last list.
}

func (a *App) updatesFile(id int64) string { return filepath.Join(a.hostDir(id), "updates.json") }

func (a *App) keepUpdates(id int64, rep agent.Report) error {
	u := hostUpdates{Token: rep.Token, Kernel: rep.Kernel, NewKernel: newerKernel(rep), List: rep.Updates, Programs: rep.Programs, NoPackages: !rep.HasPackages(), Services: rep.Services}
	// Without its open ports, a dangerous service would look safe.
	if last := a.readUpdates(id); u.Services == nil && last.Services != nil && last.Token == u.Token {
		u.Services, u.ServicesAt = last.Services, last.ServicesAt
		if st, err := os.Stat(a.updatesFile(id)); err == nil && u.ServicesAt == 0 {
			u.ServicesAt = st.ModTime().Unix()
		}
		u.ServicesAt = max(1, u.ServicesAt)
	}
	if rep.Inventory != nil {
		u.Volumes = rep.Inventory.Volumes
	}
	return common.WritePrivate(a.updatesFile(id), u)
}

func (a *App) getUpdates(http.ResponseWriter, *http.Request) (any, error) {
	hs, err := rows(a.db, `SELECT h.id,h.name,h.version NOT LIKE ?||'-%' old_agent,h.version,h.last_report,t.id target_id
		FROM (SELECT id,name,version,last_report FROM hosts WHERE state='active' UNION ALL SELECT 0,?,?||'-',unixepoch()) h
		LEFT JOIN targets t ON t.host_id=h.id AND t.kind='host' AND t.present=1 ORDER BY h.id>0,h.name`, agent.Protocol, a.cfg.HostLabel, agent.Protocol)
	if err != nil {
		return nil, err
	}
	for _, h := range hs {
		u := a.readUpdates(h["id"].(int64))
		h["silent"] = isSilent(h["version"].(string), h["last_report"].(int64))
		h["list"], h["kernel"], h["new_kernel"], h["programs"], h["no_packages"] = u.List, u.Kernel, u.NewKernel, u.Programs, u.NoPackages
		h["old_list"] = u.List != nil && time.Since(time.Unix(u.List.Time, 0)) > agent.OldLists
	}
	return hs, nil
}
