package agent

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bilgewatch/internal/common"
)

// This file has the part of the server. The agent makes the list of updates, see updates.go.

// good tells if the list is complete, so that a missing package really has no update.
func (l *UpdateList) Good() bool {
	return l != nil && l.Error == "" && time.Since(time.Unix(l.Time, 0)) <= OldLists && len(l.Late(false)) == 0
}

// late returns the sources that did not answer the last time. A source of a maker says nothing about the packages of
// the distribution.
func (l *UpdateList) Late(makers bool) (out []string) {
	if l != nil {
		for _, s := range l.Sources {
			if s.Late && (makers || !s.Maker) {
				out = append(out, s.Site+" "+s.Suite)
			}
		}
	}
	return out
}

// "apt-get update" writes the package lists of the sources to the disk. The agent compares these files with the
// installed packages, in the same way as apt. It does not start apt and does not load the lists itself.

const (
	aptLists   = "var/lib/apt/lists"
	OldLists   = 3 * 24 * time.Hour
	maxUpdates = 10000
)

type UpdateList struct {
	Time  int64       `json:"time"` // The last "apt-get update"
	Error string      `json:"error,omitempty"`
	Items []AptUpdate `json:"items"`
	// Packages that no source has anymore, usually from an older release. An update never corrects them.
	Orphans []Orphan `json:"orphans"`
	// Packages from the source of a maker. The data of the distribution is not for them.
	Foreign []string     `json:"foreign,omitempty"`
	Sources []Repository `json:"sources,omitempty"`
}

// repository has no path of the address, because some makers put a secret key there.
type Repository struct {
	Site   string `json:"site"`
	Suite  string `json:"suite"`
	Label  string `json:"label"`
	Signed int64  `json:"signed"`          // The provider made this version of the source at this time.
	Until  int64  `json:"until,omitempty"` // After this time, apt does not accept the version anymore.
	Seen   int64  `json:"seen"`            // The last answer
	Late   bool   `json:"late,omitempty"`  // apt tried it later, but got no answer.
	Maker  bool   `json:"maker,omitempty"` // It is not from the distribution.
}

// sourceLate is longer than the time between two daily runs of apt that end at different times.
const sourceLate = 24 * time.Hour

// repositories uses the time of the last change of the file status: apt sets it after each answer, also if the source has
// nothing new. If a source does not answer, its file stays the same. Tested with Debian 12 and 13, and Ubuntu 24.04.
func repositories(files []string, tried int64) (out []Repository) {
	for _, f := range files {
		base, ok := strings.CutSuffix(filepath.Base(f), "_InRelease")
		if !ok {
			if base, ok = strings.CutSuffix(filepath.Base(f), "_Release"); !ok || slices.Contains(files, strings.TrimSuffix(f, "Release")+"InRelease") {
				continue
			}
		}
		st, err := os.Stat(f)
		if err != nil {
			continue
		}
		s, head := Repository{Seen: st.ModTime().Unix()}, releaseHead(f)
		if x, ok := st.Sys().(*syscall.Stat_t); ok {
			s.Seen = int64(x.Ctim.Sec)
		}
		s.Site, _, _ = strings.Cut(base, "_")
		if _, suite, ok := strings.Cut(base, "_dists_"); ok {
			s.Suite = strings.ReplaceAll(suite, "_", "/")
		}
		s.Suite, s.Label = cmp.Or(s.Suite, head["Suite"], head["Codename"]), cmp.Or(head["Label"], head["Origin"])
		for k, t := range map[string]*int64{"Date": &s.Signed, "Valid-Until": &s.Until} {
			if x, err := time.Parse(time.RFC1123, head[k]); err == nil {
				*t = x.Unix()
			}
		}
		s.Maker = isMaker(head["Origin"])
		// A source on a disk has no server. apt does not touch its file if there is no change.
		s.Late = s.Site != "" && s.Site[0] != '[' && tried-s.Seen > int64(sourceLate/time.Second)
		out = append(out, s)
	}
	return out
}

type Orphan struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type AptUpdate struct {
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
func (l *UpdateList) check() {
	if l == nil {
		return
	}
	l.Error = common.CutText(common.ControlChar.ReplaceAllString(l.Error, " "), 300)
	l.Time = max(0, min(l.Time, common.Now()))
	l.Items = slices.DeleteFunc(append([]AptUpdate{}, l.Items[:min(len(l.Items), maxUpdates)]...), func(u AptUpdate) bool {
		return !debName.MatchString(u.Name) || !debVersion.MatchString(u.Installed) || !debVersion.MatchString(u.Version)
	})
	l.Orphans = slices.DeleteFunc(append([]Orphan{}, l.Orphans[:min(len(l.Orphans), maxUpdates)]...), func(o Orphan) bool {
		return !debName.MatchString(o.Name) || !debVersion.MatchString(o.Version)
	})
	l.Sources = slices.Clone(l.Sources[:min(len(l.Sources), 200)])
	for i := range l.Sources {
		s := &l.Sources[i]
		for _, t := range []*string{&s.Site, &s.Suite, &s.Label} {
			*t = common.CutText(common.ControlChar.ReplaceAllString(*t, " "), 100)
		}
	}
	l.Foreign = slices.DeleteFunc(slices.Clone(l.Foreign[:min(len(l.Foreign), maxUpdates)]), func(s string) bool { return !debName.MatchString(s) })
}

type installedPkg struct {
	arch, version         string
	held, security, known bool
	offers                map[string]*offer // For each version
	newest                string            // The version that apt selects without the rules of the administrator
	newestPrio            int
	// The sources with this package, and with this version of it
	distro, distroSame, maker, makerSame bool
}

type offer struct{ rule, prio int }

// add keeps the priority of a version. A rule with the name of the package decides alone, and the first rule is the
// strongest. Without such a rule, the best source decides.
func (p *installedPkg) add(version string, rule, prio int) {
	o := p.offers[version]
	if o == nil {
		p.offers[version] = &offer{rule, prio}
	} else if rule < o.rule || rule == o.rule && prio > o.prio {
		*o = offer{rule, prio}
	}
}

// best is the version that apt selects. It never installs a version with a priority below 0.
func (p *installedPkg) best() (version string) {
	version = p.version
	for v, o := range p.offers {
		if c := cmp.Compare(o.prio, p.offers[version].prio); c > 0 || c == 0 && CompareDeb(v, version) > 0 {
			version = v
		}
	}
	if p.offers[version].prio < 0 {
		return p.version
	}
	return version
}

// foreign tells that the package is from the source of its maker, also if the distribution has a package with this name.
func (p *installedPkg) foreign() bool {
	return !p.distroSame && (p.makerSame || p.maker && !p.distro)
}

// updates returns nil if the system has no package lists. The local agent looks each minute, so it reads the
// large files only after a change.
func (g *Agent) updates(status []byte) *UpdateList {
	files, _ := filepath.Glob(filepath.Join(g.Root, aptLists, "*_*"))
	rules, _ := filepath.Glob(filepath.Join(g.Root, "etc/apt/preferences.d/*"))
	rules = append([]string{filepath.Join(g.Root, "etc/apt/preferences")}, rules...) // The first rule is the strongest.
	key := common.HashOf(string(status))
	for _, f := range slices.Concat(files, rules) {
		if st, err := os.Stat(f); err == nil {
			key += fmt.Sprint(f, st.Size(), st.ModTime())
		}
	}
	list := &UpdateList{}
	// apt keeps the time of the server for the files. Only the folders show when it looked for new ones.
	for _, d := range []string{aptLists, aptLists + "/partial"} {
		if st, err := os.Stat(filepath.Join(g.Root, d)); err == nil {
			list.Time = max(list.Time, st.ModTime().Unix())
		}
	}
	list.Sources = repositories(files, list.Time)
	if hash := common.HashOf(key); hash == g.aptKey {
		list.Items, list.Orphans, list.Foreign, list.Error = g.aptList.Items, g.aptList.Orphans, g.aptList.Foreign, g.aptList.Error
	} else {
		var err error
		if list.Items, list.Orphans, list.Foreign, err = findUpdates(files, rules, status); errors.Is(err, errNoLists) {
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
		g.aptKey, g.aptList, g.aptDate = hash, *list, newest
	}
	if !g.aptDate.IsZero() && time.Since(g.aptDate) > 7*24*time.Hour {
		list.Time = min(list.Time, g.aptDate.Unix())
	}
	return list
}

var errNoLists = errors.New("there are no package lists")

func findUpdates(files, rules []string, status []byte) (out []AptUpdate, orphans []Orphan, foreign []string, err error) {
	out, orphans = []AptUpdate{}, []Orphan{}
	pkgs, pins := map[string][]*installedPkg{}, readPins(rules)
	err = Stanzas(bytes.NewReader(status), func(f map[string]string) {
		s := strings.Fields(f["Status"])
		if len(s) == 3 && s[2] == "installed" {
			src := sourceName(f)
			// Old kernels are normal: apt keeps some of them and removes the others itself.
			p := &installedPkg{known: KernelSource.MatchString(src), arch: f["Architecture"], version: f["Version"], held: s[0] == "hold", offers: map[string]*offer{}, newest: f["Version"], newestPrio: 100}
			rule, prio := packagePrio(pins, installedSource, f["Package"], src, p.version, sourcePrio(pins, installedSource))
			p.add(p.version, rule, prio)
			pkgs[f["Package"]] = append(pkgs[f["Package"]], p)
		}
	})
	if err != nil {
		return out, orphans, nil, err
	}
	n := 0
	for _, name := range files {
		plainName, _, _ := strings.Cut(filepath.Base(name), "_Packages.")
		if !strings.HasSuffix(name, "_Packages") && plainName == filepath.Base(name) {
			continue
		}
		n++
		src := listSource(name, files)
		general := sourcePrio(pins, src)
		if err := readList(name, func(f map[string]string) {
			for _, p := range pkgs[f["Package"]] {
				if a := f["Architecture"]; a != p.arch && a != "all" && p.arch != "all" {
					continue
				}
				same := f["Version"] == p.version
				p.known = true
				if src.maker {
					p.maker, p.makerSame = true, p.makerSame || same
				} else {
					p.distro, p.distroSame = true, p.distroSame || same
				}
				// Ubuntu gives an update to more and more computers. Until 100 %, apt can wait with it.
				if n := f["Phased-Update-Percentage"]; n != "" && n != "100" {
					continue
				}
				c := CompareDeb(f["Version"], p.version)
				if c < 0 {
					continue
				}
				if c > 0 && src.security {
					p.security = true
				}
				if prio := src.prio; prio > p.newestPrio || prio == p.newestPrio && CompareDeb(f["Version"], p.newest) > 0 {
					p.newest, p.newestPrio = f["Version"], prio
				}
				rule, prio := packagePrio(pins, src, f["Package"], sourceName(f), f["Version"], general)
				p.add(f["Version"], rule, prio)
			}
		}); err != nil {
			return out, orphans, nil, err
		}
	}
	if n == 0 {
		return out, orphans, nil, errNoLists
	}
	for name, list := range pkgs {
		for _, p := range list {
			full := name
			if len(list) > 1 {
				full += ":" + p.arch
			}
			if !p.known {
				orphans = append(orphans, Orphan{full, p.version})
			}
			if p.foreign() {
				foreign = append(foreign, full)
			}
			u := AptUpdate{Name: full, Installed: p.version, Version: p.best(), Security: p.security, Held: p.held}
			if CompareDeb(u.Version, p.version) <= 0 {
				if u.Version, u.Held = p.newest, true; CompareDeb(p.newest, p.version) <= 0 {
					continue
				}
			}
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b AptUpdate) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(orphans, func(a, b Orphan) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(foreign)
	return out, orphans, foreign, nil
}

// The source package. The field also has the version if it is a different one.
func sourceName(f map[string]string) string {
	s, _, _ := strings.Cut(cmp.Or(f["Source"], f["Package"]), " ")
	return s
}

// apt gives this name to the installed packages.
var installedSource = aptSource{prio: 100, site: "(installed)", head: map[string]string{"Suite": "now"}}

type aptSource struct {
	prio            int  // As apt does without a rule
	security, maker bool // It only has security updates. It is from a maker and not from the distribution.
	site, component string
	head            map[string]string
}

// isMaker is false for example for "Debian Backports" and "UbuntuESM".
func isMaker(origin string) bool {
	return origin != "" && !strings.HasPrefix(origin, "Debian") && !strings.HasPrefix(origin, "Ubuntu")
}

func listSource(list string, files []string) aptSource {
	release, size := "", 0
	for _, f := range files {
		for _, end := range []string{"_InRelease", "_Release"} {
			if p, ok := strings.CutSuffix(f, end); ok && len(p) > size && strings.HasPrefix(list, p+"_") {
				release, size = f, len(p)
			}
		}
	}
	prio, head := 500, releaseHead(release)
	if head["NotAutomatic"] == "yes" {
		prio = 1
		if head["ButAutomaticUpgrades"] == "yes" {
			prio = 100
		}
	}
	base := filepath.Base(list)
	site, _, _ := strings.Cut(base, "_")
	component := ""
	if i := strings.LastIndex(base, "_binary-"); i > 0 {
		component = base[strings.LastIndex(base[:i], "_")+1 : i]
	}
	return aptSource{prio, head["Label"] == "Debian-Security" || strings.HasSuffix(head["Suite"], "-security"), isMaker(head["Origin"]), site, component, head}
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
		return Stanzas(f, each)
	case ".gz":
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		return Stanzas(z, each)
	default:
		return fmt.Errorf("the agent cannot read package lists with the compression %q", ext)
	}
}

// Stanzas reads only the fields that findUpdates needs. The lists of Debian have more than 50 MB.
func Stanzas(r io.Reader, each func(map[string]string)) error {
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

// pin is one rule in the preferences of apt.
type pin struct {
	packages  []string
	kind, arg string // For example "release" and "a=stable,o=Debian"
	prio      int
}

const never = -32768

func readPins(files []string) (out []pin) {
	for _, name := range files {
		if e := filepath.Ext(name); e != "" && e != ".pref" && filepath.Base(name) != "preferences" {
			continue // apt also ignores these files.
		}
		b, _ := os.ReadFile(name)
		var p pin
		add := func() {
			if len(p.packages) > 0 && p.kind != "" && p.prio != 0 && (p.prio != never || p.general()) { // As in apt.
				out = append(out, p)
			}
			p = pin{}
		}
		for l := range strings.Lines(string(b)) {
			k, v, _ := strings.Cut(l, ":")
			switch strings.ToLower(k) {
			case "package":
				p.packages = strings.Fields(v)
			case "pin":
				p.kind, p.arg, _ = strings.Cut(strings.TrimSpace(v), " ")
			case "pin-priority":
				if v = strings.TrimSpace(v); v == "never" {
					p.prio = never
				} else {
					p.prio, _ = strconv.Atoi(v)
				}
			}
			if strings.TrimSpace(l) == "" {
				add()
			}
		}
		add()
	}
	return out
}

func (p pin) general() bool { return len(p.packages) == 1 && p.packages[0] == "*" }

// pinMatch compares with a text, with a pattern such as "ngin*", or with a regular expression between two "/".
func pinMatch(pattern, s string) bool {
	if n := len(pattern); n > 2 && pattern[0] == '/' && pattern[n-1] == '/' {
		re, err := regexp.Compile("(?i)" + pattern[1:n-1])
		return err == nil && re.MatchString(s)
	}
	ok, _ := path.Match(pattern, s)
	return ok
}

func (p pin) source(s aptSource) bool {
	arg := strings.Trim(strings.TrimSpace(p.arg), `"`)
	has := func(pattern, field string) bool {
		return s.head[field] != "" && pinMatch(strings.ToLower(pattern), strings.ToLower(s.head[field]))
	} // Only here, the case is not important.
	switch p.kind {
	case "origin":
		return pinMatch(arg, s.site)
	case "release":
		for _, x := range strings.Split(arg, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(x), "=")
			if v = strings.Trim(v, `"`); !ok { // Only a name, for example "trixie"
				if !has(k, "Suite") && !has(k, "Codename") && !has(k, "Version") {
					return false
				}
				continue
			}
			if k == "c" && !pinMatch(v, s.component) {
				return false
			}
			if f := map[string]string{"a": "Suite", "n": "Codename", "o": "Origin", "l": "Label", "v": "Version"}[k]; f != "" && !has(v, f) {
				return false
			}
		}
		return true
	}
	return false
}

// sourcePrio uses the first rule for all packages.
func sourcePrio(pins []pin, s aptSource) int {
	for _, p := range pins {
		if p.general() && p.source(s) {
			return p.prio
		}
	}
	return s.prio
}

// packagePrio uses the first rule with the name of the package. Such a rule is stronger than a rule for all packages.
func packagePrio(pins []pin, s aptSource, name, src, version string, general int) (rule, prio int) {
	for i, p := range pins {
		if p.general() || !slices.ContainsFunc(p.packages, func(g string) bool {
			if g, ok := strings.CutPrefix(g, "src:"); ok {
				return pinMatch(g, src)
			}
			g, _, _ = strings.Cut(g, ":")
			return pinMatch(g, name)
		}) {
			continue
		}
		if p.kind == "version" && pinMatch(strings.TrimSpace(p.arg), version) || p.source(s) {
			return i, p.prio
		}
	}
	return len(pins), general
}

// CompareDeb compares two versions with the rules of dpkg.
func CompareDeb(a, b string) int {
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
