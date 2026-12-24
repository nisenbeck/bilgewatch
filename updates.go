package main

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// "apt-get update" writes the package lists of the sources to the disk. The agent compares these files with the
// installed packages, in the same way as apt. It does not start apt and does not load the lists itself.

const (
	aptLists   = "var/lib/apt/lists"
	oldLists   = 3 * 24 * time.Hour
	maxUpdates = 10000
)

type updateList struct {
	Time  int64       `json:"time"` // The last "apt-get update"
	Error string      `json:"error,omitempty"`
	Items []aptUpdate `json:"items"`
	// Packages that no source has anymore, usually from an older release. An update never corrects them.
	Orphans []orphan `json:"orphans"`
}

type orphan struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type aptUpdate struct {
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Version   string `json:"version"`
	Security  bool   `json:"security"`
	Held      bool   `json:"held"` // "apt-mark hold", or a rule in the preferences has the name of the package.
}

var (
	debName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,150}(:[a-z0-9-]{1,20})?$`)
	debVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~-]{1,150}$`)
)

// check removes what is not valid. The packages of the host are more important, so the report stays good.
func (l *updateList) check() {
	if l == nil {
		return
	}
	l.Error = cutText(controlChar.ReplaceAllString(l.Error, " "), 300)
	l.Time = max(0, min(l.Time, now()))
	l.Items = slices.DeleteFunc(append([]aptUpdate{}, l.Items[:min(len(l.Items), maxUpdates)]...), func(u aptUpdate) bool {
		return !debName.MatchString(u.Name) || !debVersion.MatchString(u.Installed) || !debVersion.MatchString(u.Version)
	})
	l.Orphans = slices.DeleteFunc(append([]orphan{}, l.Orphans[:min(len(l.Orphans), maxUpdates)]...), func(o orphan) bool {
		return !debName.MatchString(o.Name) || !debVersion.MatchString(o.Version)
	})
}

type installedPkg struct {
	arch, version         string
	held, security, known bool
	best                  string
	prio                  int
}

// updates returns nil if the system has no package lists. The local agent looks each minute, so it reads the
// large files only after a change.
func (g *agent) updates(status []byte) *updateList {
	files, _ := filepath.Glob(filepath.Join(g.root, aptLists, "*_*"))
	rules, _ := filepath.Glob(filepath.Join(g.root, "etc/apt/preferences.d/*"))
	rules = append(rules, filepath.Join(g.root, "etc/apt/preferences"))
	key := hashOf(string(status))
	for _, f := range slices.Concat(files, rules) {
		if st, err := os.Stat(f); err == nil {
			key += fmt.Sprint(f, st.Size(), st.ModTime())
		}
	}
	list := &updateList{}
	// apt keeps the time of the server for the files. Only the folders show when it looked for new ones.
	for _, d := range []string{aptLists, aptLists + "/partial"} {
		if st, err := os.Stat(filepath.Join(g.root, d)); err == nil {
			list.Time = max(list.Time, st.ModTime().Unix())
		}
	}
	if hash := hashOf(key); hash == g.aptKey {
		list.Items, list.Orphans, list.Error = g.aptList.Items, g.aptList.Orphans, g.aptList.Error
		list.Time = min(list.Time, g.aptList.Time)
	} else {
		var err error
		if list.Items, list.Orphans, err = findUpdates(files, rules, status); errors.Is(err, errNoLists) {
			return nil
		} else if err != nil {
			list.Error = err.Error()
		}
		// The folders also change if "apt-get update" fails. The files of the sources then become too old: Debian and
		// Ubuntu sign them again at least each week.
		newest := time.Time{}
		for _, f := range files {
			if t, err := time.Parse(time.RFC1123, releaseHead(f)["Date"]); err == nil && t.After(newest) {
				newest = t
			}
		}
		g.aptKey, g.aptList = hash, *list
		g.aptList.Time = math.MaxInt64
		if !newest.IsZero() && time.Since(newest) > 7*24*time.Hour {
			g.aptList.Time = newest.Unix()
		}
		list.Time = min(list.Time, g.aptList.Time)
	}
	return list
}

var errNoLists = errors.New("there are no package lists")

func findUpdates(files, rules []string, status []byte) (out []aptUpdate, orphans []orphan, err error) {
	out, orphans = []aptUpdate{}, []orphan{}
	pkgs := map[string][]*installedPkg{}
	err = stanzas(bytes.NewReader(status), func(f map[string]string) {
		s := strings.Fields(f["Status"])
		if len(s) == 3 && s[2] == "installed" {
			src, _, _ := strings.Cut(cmp.Or(f["Source"], f["Package"]), " ")
			// Old kernels are normal: apt keeps some of them and removes the others itself.
			pkgs[f["Package"]] = append(pkgs[f["Package"]], &installedPkg{known: kernelSource.MatchString(src), arch: f["Architecture"], version: f["Version"], held: s[0] == "hold", best: f["Version"], prio: 100})
		}
	})
	if err != nil {
		return out, orphans, err
	}
	n := 0
	for _, name := range files {
		plainName, _, _ := strings.Cut(filepath.Base(name), "_Packages.")
		if !strings.HasSuffix(name, "_Packages") && plainName == filepath.Base(name) {
			continue
		}
		n++
		prio, security := listSource(name, files)
		if err := readList(name, func(f map[string]string) {
			for _, p := range pkgs[f["Package"]] {
				if a := f["Architecture"]; a != p.arch && a != "all" && p.arch != "all" {
					continue
				}
				p.known = true
				// Ubuntu gives an update to more and more computers. Until 100 %, apt can wait with it.
				if n := f["Phased-Update-Percentage"]; n != "" && n != "100" {
					continue
				}
				c := compareDeb(f["Version"], p.version)
				if c < 0 {
					continue
				}
				if c > 0 && security {
					p.security = true
				}
				if prio > p.prio || prio == p.prio && compareDeb(f["Version"], p.best) > 0 {
					p.best, p.prio = f["Version"], prio
				}
			}
		}); err != nil {
			return out, orphans, err
		}
	}
	if n == 0 {
		return out, orphans, errNoLists
	}
	pinned := pinnedNames(rules)
	for name, list := range pkgs {
		for _, p := range list {
			full := name
			if len(list) > 1 {
				full += ":" + p.arch
			}
			if !p.known {
				orphans = append(orphans, orphan{full, p.version})
			}
			if compareDeb(p.best, p.version) <= 0 {
				continue
			}
			u := aptUpdate{Name: full, Installed: p.version, Version: p.best, Security: p.security,
				Held: p.held || slices.ContainsFunc(pinned, func(g string) bool { ok, _ := path.Match(g, name); return ok })}
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b aptUpdate) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(orphans, func(a, b orphan) int { return strings.Compare(a.Name, b.Name) })
	return out, orphans, nil
}

// listSource returns the priority of a package list, as apt does without a rule, and if it only has security updates.
func listSource(list string, files []string) (prio int, security bool) {
	release, size := "", 0
	for _, f := range files {
		for _, end := range []string{"_InRelease", "_Release"} {
			if p, ok := strings.CutSuffix(f, end); ok && len(p) > size && strings.HasPrefix(list, p+"_") {
				release, size = f, len(p)
			}
		}
	}
	prio = 500
	head := releaseHead(release)
	if head["NotAutomatic"] == "yes" {
		prio = 1
		if head["ButAutomaticUpgrades"] == "yes" {
			prio = 100
		}
	}
	return prio, head["Label"] == "Debian-Security" || strings.HasSuffix(head["Suite"], "-security")
}

// releaseHead reads the first lines of a Release file. It is empty for all other files.
func releaseHead(name string) map[string]string {
	head := map[string]string{}
	if !strings.HasSuffix(name, "_InRelease") && !strings.HasSuffix(name, "_Release") {
		return head
	}
	f, err := os.Open(name)
	if err != nil {
		return head
	}
	defer f.Close()
	for s := bufio.NewScanner(io.LimitReader(f, 64<<10)); s.Scan(); {
		k, v, ok := strings.Cut(s.Text(), ":")
		if k == "MD5Sum" || strings.HasPrefix(k, "SHA") {
			break
		}
		if ok {
			head[k] = strings.TrimSpace(v)
		}
	}
	return head
}

func readList(name string, each func(map[string]string)) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	switch ext := filepath.Ext(name[strings.LastIndex(name, "_"):]); ext {
	case "":
		return stanzas(f, each)
	case ".gz":
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		return stanzas(z, each)
	default:
		return fmt.Errorf("the agent cannot read package lists with the compression %q", ext)
	}
}

// stanzas reads only the fields that findUpdates needs. The lists of Debian have more than 50 MB.
func stanzas(r io.Reader, each func(map[string]string)) error {
	b, f := bufio.NewReaderSize(r, 256<<10), map[string]string{}
	for long := false; ; {
		line, err := b.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			long = true
			continue
		}
		if long { // The end of a very long line. No necessary field is so long.
			line, long = []byte("-"), false
		}
		line = bytes.TrimRight(line, "\r\n")
		if k, v, ok := bytes.Cut(line, []byte(":")); ok {
			switch string(k) {
			case "Package", "Version", "Architecture", "Status", "Source", "Phased-Update-Percentage":
				f[string(k)] = string(bytes.TrimSpace(v))
			}
		}
		if (len(line) == 0 || err != nil) && f["Package"] != "" {
			each(f)
			clear(f)
		}
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// pinnedNames returns the packages with their own rule in the preferences of apt. The agent does not calculate
// the result of the rule. A rule for all packages ("*") has no effect here.
func pinnedNames(files []string) []string {
	out := []string{}
	for _, name := range files {
		if e := filepath.Ext(name); e != "" && e != ".pref" && filepath.Base(name) != "preferences" {
			continue // apt also ignores these files.
		}
		b, _ := os.ReadFile(name)
		for l := range strings.Lines(string(b)) {
			if v, ok := strings.CutPrefix(l, "Package:"); ok {
				for _, p := range strings.Fields(v) {
					if p != "*" {
						out = append(out, p)
					}
				}
			}
		}
	}
	return out
}

// compareDeb compares two versions with the rules of dpkg.
func compareDeb(a, b string) int {
	split := func(s string) (epoch int, version, revision string) {
		if e, rest, ok := strings.Cut(s, ":"); ok {
			epoch, _ = strconv.Atoi(e)
			s = rest
		}
		if i := strings.LastIndex(s, "-"); i >= 0 {
			return epoch, s[:i], s[i+1:]
		}
		return epoch, s, ""
	}
	e1, v1, r1 := split(a)
	e2, v2, r2 := split(b)
	return cmp.Or(cmp.Compare(e1, e2), compareDebPart(v1, v2), compareDebPart(r1, r2))
}

func compareDebPart(a, b string) int {
	digit := func(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	order := func(s string, i int) int { // "~" is before the end of the text, and letters are before other characters.
		switch {
		case i >= len(s) || digit(s, i):
			return 0
		case s[i] == '~':
			return -1
		case s[i] >= 'A' && s[i] <= 'Z' || s[i] >= 'a' && s[i] <= 'z':
			return int(s[i])
		}
		return int(s[i]) + 256
	}
	number := func(s string, i int) (string, int) {
		start := i
		for digit(s, i) {
			i++
		}
		return strings.TrimLeft(s[start:i], "0"), i
	}
	for i, j := 0, 0; i < len(a) || j < len(b); {
		for i < len(a) && !digit(a, i) || j < len(b) && !digit(b, j) {
			if c := cmp.Compare(order(a, i), order(b, j)); c != 0 {
				return c
			}
			i, j = i+1, j+1
		}
		var x, y string
		x, i = number(a, min(i, len(a)))
		y, j = number(b, min(j, len(b)))
		if c := cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y)); c != 0 {
			return c
		}
	}
	return 0
}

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
}

func (a *App) updatesFile(id int64) string { return filepath.Join(a.hostDir(id), "updates.json") }

func (a *App) keepUpdates(id int64, rep agentReport) error {
	return writePrivate(a.updatesFile(id), hostUpdates{rep.Token, rep.Kernel, newerKernel(rep), rep.Updates})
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
		h["list"], h["kernel"], h["new_kernel"] = u.List, u.Kernel, u.NewKernel
		h["old_list"] = u.List != nil && time.Since(time.Unix(u.List.Time, 0)) > oldLists
	}
	return hs, nil
}
