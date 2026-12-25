package server

import (
	"archive/zip"
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/docker"
)

// Signs of an attack: packages that are known to be malicious, new programs in containers and changed files of the
// system. Bilgewatch sees them some time after the attack. It does not stop an attack.

// ---- Known malicious packages ----

// The OpenSSF collects malicious packages, and OSV publishes the data. Bilgewatch loads all of it and compares it here,
// so the names of your packages do not go to a different server.
var osvURL = "https://osv-vulnerabilities.storage.googleapis.com/"

const maxNewMalware = 2000 // With more changes, one large download is better than many small ones.

var (
	malwareID = regexp.MustCompile(`^MAL-\d{4}-\d{1,9}$`)
	// The types of Trivy, and the names in the data of OSV
	ecosystems = map[string]string{
		"node-pkg": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm",
		"python-pkg": "PyPI", "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "uv": "PyPI",
		"gemspec": "RubyGems", "bundler": "RubyGems", "gobinary": "Go", "gomod": "Go", "rustbinary": "crates.io", "cargo": "crates.io",
		"composer": "Packagist", "composer-vendor": "Packagist", "nuget": "NuGet", "dotnet-core": "NuGet", "packages-props": "NuGet",
		"jar": "Maven", "pom": "Maven", "gradle": "Maven",
	}
	pythonName = regexp.MustCompile(`[-_.]+`)
)

type osvEntry struct {
	ID, Withdrawn string
	Affected      []struct {
		Package struct{ Name, Ecosystem string }
		Ranges  []struct {
			Type   string
			Events []map[string]string
		}
		Versions []string
	}
}

// badVersions tells which versions of a package are malicious.
type badVersions struct {
	Versions []string    `json:"v,omitempty"`
	Ranges   [][3]string `json:"r,omitempty"` // The first bad version, the first good one, and the last bad one
}

type malware struct {
	eco, name, id string
	bad           badVersions
}

func malwareName(eco, name string) string {
	switch eco {
	case "PyPI":
		return pythonName.ReplaceAllString(strings.ToLower(name), "-")
	case "NuGet", "Packagist":
		return strings.ToLower(name)
	}
	return name
}

// list returns one entry for each package. An entry that is withdrawn has none.
func (e osvEntry) list() (out []malware) {
	if e.Withdrawn != "" || !malwareID.MatchString(e.ID) {
		return nil
	}
	for _, a := range e.Affected {
		m := malware{eco: a.Package.Ecosystem, name: malwareName(a.Package.Ecosystem, a.Package.Name), id: e.ID}
		// An entry can have the same package more than one time.
		i := slices.IndexFunc(out, func(x malware) bool { return x.eco == m.eco && x.name == m.name })
		if i >= 0 {
			m = out[i]
			out = slices.Delete(out, i, i+1)
		}
		for _, v := range a.Versions {
			m.bad.Versions = append(m.bad.Versions, strings.TrimPrefix(v, "v"))
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			open := false
			for _, ev := range r.Events {
				if v, ok := ev["introduced"]; ok {
					m.bad.Ranges, open = append(m.bad.Ranges, [3]string{v}), true
				}
				for i, k := range []string{"fixed", "last_affected"} {
					if v, ok := ev[k]; ok && open {
						m.bad.Ranges[len(m.bad.Ranges)-1][i+1], open = v, false
					}
				}
			}
		}
		out = append(out, m)
	}
	return out
}

func (b badVersions) has(v string) bool {
	v = strings.TrimPrefix(v, "v")
	return slices.Contains(b.Versions, v) || slices.ContainsFunc(b.Ranges, func(r [3]string) bool {
		return (r[0] == "0" || agent.CompareDeb(v, r[0]) >= 0) && (r[1] == "" || agent.CompareDeb(v, r[1]) < 0) && (r[2] == "" || agent.CompareDeb(v, r[2]) <= 0)
	})
}

// malwareChanges reads the start of the list of changes, up to the last known time. The newest change comes first.
func malwareChanges(ctx context.Context, since string) (next string, changed map[string]bool, err error) {
	changed = map[string]bool{}
	known := slices.Collect(maps.Values(ecosystems))
	err = fetch(ctx, osvURL+"modified_id.csv", func(r io.Reader) error {
		s := bufio.NewScanner(r)
		for s.Scan() {
			t, id, ok := strings.Cut(s.Text(), ",")
			if !ok || len(t) < 19 {
				return errors.New("the list of changes is not valid")
			}
			if t = t[:19]; next == "" {
				next = t
			}
			if since == "" || t < since || len(changed) > maxNewMalware {
				return nil
			}
			if eco, name, _ := strings.Cut(id, "/"); malwareID.MatchString(name) && slices.Contains(known, eco) {
				changed[id] = true
			}
		}
		return s.Err()
	})
	if err == nil && next == "" {
		err = errors.New("the list of changes is empty")
	}
	return next, changed, err
}

// allMalware loads the complete data. The file for npm has more than 200 MB.
func (a *App) allMalware(ctx context.Context) (out []malware, err error) {
	dir, err := os.MkdirTemp(filepath.Join(a.cfg.DataDir, "tmp"), "malware-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	for _, eco := range slices.Compact(slices.Sorted(maps.Values(ecosystems))) {
		file := filepath.Join(dir, "all.zip")
		if err := fetchLarge(ctx, osvURL+eco+"/all.zip", 1<<30, 20*time.Minute, func(r io.Reader) error {
			f, err := os.Create(file)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, r)
			return errors.Join(err, f.Close())
		}); err != nil {
			return nil, err
		}
		z, err := zip.OpenReader(file)
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			if ctx.Err() != nil || !malwareID.MatchString(strings.TrimSuffix(f.Name, ".json")) {
				continue
			}
			r, err := f.Open()
			var e osvEntry
			if err == nil {
				err = json.NewDecoder(io.LimitReader(r, 16<<20)).Decode(&e)
				r.Close()
			}
			if err != nil {
				z.Close()
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			out = append(out, e.list()...)
		}
		z.Close()
	}
	if len(out) == 0 {
		err = errors.New("the data has no malicious packages")
	}
	return out, errors.Join(err, ctx.Err())
}

// updateMalware loads all data the first time, and then only the changes.
func (a *App) updateMalware(ctx context.Context) error {
	if a.setting("scan_compromise") != "1" {
		return nil
	}
	since := a.setting("malware_since")
	next, changed, err := malwareChanges(ctx, since)
	if err != nil {
		return err
	}
	var list []malware
	all := since == "" || len(changed) > maxNewMalware
	if all {
		if list, err = a.allMalware(ctx); err != nil {
			return err
		}
	}
	for id := range changed {
		if all {
			break
		}
		var e osvEntry
		if err := fetch(ctx, osvURL+id+".json", func(r io.Reader) error { return json.NewDecoder(r).Decode(&e) }); err != nil && !errors.Is(err, docker.ErrNotFound) { // OSV deleted the entry.
			return err
		}
		list = append(list, e.list()...)
	}
	if err := a.saveMalware(list, changed, all); err != nil {
		return err
	}
	if err := a.setSetting("malware_since", next); err != nil {
		return err
	}
	if len(list)+len(changed) == 0 {
		return nil
	}
	return a.compareMalware()
}

func (a *App) saveMalware(list []malware, changed map[string]bool, all bool) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if all {
		if _, err := tx.Exec("DELETE FROM malware"); err != nil {
			return err
		}
	}
	for id := range changed {
		if _, err := tx.Exec("DELETE FROM malware WHERE id=?", path.Base(id)); err != nil {
			return err
		}
	}
	st, err := tx.Prepare("INSERT OR REPLACE INTO malware(eco,name,id,versions) VALUES(?,?,?,?)")
	if err != nil {
		return err
	}
	for _, m := range list {
		b, _ := json.Marshal(m.bad)
		if _, err := st.Exec(m.eco, m.name, m.id, string(b)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// findMalware returns a finding for each package that is in the data.
func (a *App) findMalware(pkgs []Package) (out []Finding, err error) {
	st, err := a.db.Prepare("SELECT id,versions FROM malware WHERE eco=? AND name=?")
	if err != nil {
		return nil, err
	}
	defer st.Close()
	seen := map[string]bool{}
	for _, p := range pkgs {
		eco := ecosystems[p.Eco]
		// This package.json is from the software in the image itself. Its name can be the same as the one of a bad package.
		own := p.Eco == "node-pkg" && !strings.Contains(p.Location, "node_modules/")
		// npm replaces a deleted package with an empty one that has this version.
		empty := eco == "npm" && strings.Contains(p.Version, "-security")
		if eco == "" || own || empty {
			continue
		}
		ids, err := badIDs(st, eco, p)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			f := Finding{Class: "compromise", Rule: id, Pkg: p.Name, Eco: p.Eco, Installed: p.Version, Location: p.Location, Layer: p.Layer, Sev: sevCritical,
				Message: "The package is in the list of malicious packages of the OpenSSF."}
			f.FP = strings.Join([]string{f.Class, f.Rule, f.Pkg, f.Eco, f.Location}, "|")
			if !seen[f.FP] {
				seen[f.FP], out = true, append(out, f)
			}
		}
	}
	return out, nil
}

func badIDs(st *sql.Stmt, eco string, p Package) (out []string, err error) {
	rs, err := st.Query(eco, malwareName(eco, p.Name))
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var id, versions string
		var bad badVersions
		if err := rs.Scan(&id, &versions); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(versions), &bad); err != nil {
			return nil, err
		}
		if bad.has(p.Version) {
			out = append(out, id)
		}
	}
	return out, rs.Err()
}

// compareMalware looks at the known packages of all targets after an update of the data. A target with a different
// result gets a new scan.
func (a *App) compareMalware() error {
	want, have := map[int64]string{}, map[int64]string{}
	ts, err := rows(a.db, "SELECT id FROM targets WHERE present=1 AND enabled=1 AND last_scan_at>0 AND kind NOT IN ('host','container')")
	if err != nil {
		return err
	}
	for _, t := range ts {
		id := t["id"].(int64)
		ps, err := rows(a.db, "SELECT name,version,eco,location FROM packages WHERE target_id=?", id)
		if err != nil {
			return err
		}
		pkgs := []Package{}
		for _, p := range ps {
			pkgs = append(pkgs, Package{Name: p["name"].(string), Version: p["version"].(string), Eco: p["eco"].(string), Location: p["location"].(string)})
		}
		fs, err := a.findMalware(pkgs)
		if err != nil {
			return err
		}
		fps := []string{}
		for _, f := range fs {
			fps = append(fps, f.FP)
		}
		slices.Sort(fps)
		want[id] = strings.Join(fps, "\n")
	}
	fs, err := rows(a.db, "SELECT target_id,fp FROM findings WHERE class='compromise' AND rule LIKE 'MAL-%' AND resolved_at=0 ORDER BY fp")
	if err != nil {
		return err
	}
	for _, f := range fs {
		id := f["target_id"].(int64)
		have[id] = strings.TrimPrefix(have[id]+"\n"+f["fp"].(string), "\n")
	}
	for id, w := range want {
		if w != have[id] {
			log.Printf("the data about malicious packages changes the result of the target %d", id)
			if err := a.queueOne(id, "malicious package", ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- Findings ----

var compromiseRules = map[string]Rule{
	"IOC-001": {Title: "A program in the container is not in its image", Description: "Somebody or something added or changed this program after the start of the container. Attackers do this, for example to start a crypto miner. A container that installs software when it starts also causes this finding.",
		Resolution: "Examine which process made the file, for example with \"docker diff\" and the logs of the container. If you do not know it, stop the container, keep a copy of the file, and change the passwords and keys of the container. Then create the container again from a new image. If the container always installs this program, put the program into the image or add an exception."},
	"IOC-002": {Title: "A system file is different from its package", Description: "The checksum of this program or library is not the one of its Debian or Ubuntu package. Attackers replace such files to hide or to get passwords. A person who changed the file, or a defective disk, also causes this finding.",
		Resolution: "Compare the file with the package: \"dpkg --verify\" and the name of the package. If you do not know the reason for the change, disconnect the server from the network before you examine it. An attacker with root rights can change more than this file, so a new installation is the safe solution. If the change is correct, install the package again or add an exception."},
	"IOC-003": {Title: "A library is loaded into all programs", Description: "The file /etc/ld.so.preload has an entry. Rootkits use this to hide files and processes. Usually this file does not exist on Debian and Ubuntu. Some tools, for example for memory management or for a log of commands, also use it.",
		Resolution: "Find out which package contains the library: \"dpkg -S\" and the path. If you do not know the reason, disconnect the server from the network before you examine it. A new installation is the safe solution."},
	"IOC-004": {Title: "A second user has all rights of root", Description: "A user with the ID 0 is the same as root, but has a different name and password. Attackers add such a user to come back later.",
		Resolution: "Ask all administrators of the server about this user. If you need the user, use \"sudo\" and a usual ID. If you do not know the reason, disconnect the server from the network before you examine it. A new installation is the safe solution."},
	"IOC-005": {Title: "An unknown program runs with root rights", Description: "The program has the SUID bit of root or strong capabilities, but it is not from a package. Attackers put such a program on a server to get root rights again from any user. Software that you installed without apt can also have such a program.",
		Resolution: "Find out where the program comes from. If it does not need root rights, remove the SUID bit with \"chmod u-s\" or the capabilities with \"setcap -r\", and the path. If you do not know the reason, disconnect the server from the network before you examine it. A new installation is the safe solution."},
	"IOC-006": {Title: "A service or cron job starts a program from an unusual folder", Description: "The program is in a temporary folder, in a hidden folder or in the folder of a user. A person with fewer rights can possibly replace it there. Malicious software often starts again from such a folder after a restart of the server. Your own scripts in /root or /home also cause this finding.",
		Resolution: "Examine the program and the file that starts it. If you know the program, move it to a folder such as /usr/local/bin that only root can write to, or add an exception. If you do not know the reason, disconnect the server from the network before you examine it. A new installation is the safe solution."},
	"IOC-007": {Title: "A usual program gives each user the rights of root", Description: "Somebody gave the SUID bit or strong capabilities to a shell, an interpreter or a different tool that can start programs or change files. No Debian or Ubuntu package does this. Attackers do it to get root rights again from any user.",
		Resolution: "Ask all administrators of the server about this change. Remove the SUID bit with \"chmod u-s\" or the capabilities with \"setcap -r\", and the path. If you do not know the reason, disconnect the server from the network before you examine it. A new installation is the safe solution."},
}

// enabledUnit is the link that "systemctl enable" makes. An instance such as a@1.service links to a@.service.
var enabledUnit = regexp.MustCompile(`\.(wants|requires)/([^/@]+@?)[^/]*(\.[a-z]+)$`)

// isUnitLink tells if s is only the link to a unit that l also has with the same program.
func isUnitLink(s agent.Sign, l []agent.Sign) bool {
	m := enabledUnit.FindStringSubmatch(s.Where)
	return m != nil && slices.ContainsFunc(l, func(o agent.Sign) bool {
		unit := path.Base(o.Where)
		return o.Rule == s.Rule && o.Name == s.Name && !enabledUnit.MatchString(o.Where) && (unit == path.Base(s.Where) || unit == m[2]+m[3])
	})
}

func signFindings(l []agent.Sign) (out []Finding) {
	for _, s := range l {
		if isUnitLink(s, l) {
			continue
		}
		if agent.HostRules[s.Rule] == "" {
			continue // addHostChecks shows these.
		}
		f := Finding{Class: "compromise", Rule: s.Rule, Pkg: s.Name, Location: s.Where, Sev: sevHigh, Message: agent.HostRules[s.Rule]}
		if !s.Severe() {
			f.Sev, f.Message = sevMedium, "This file starts a program from the folder of a user."
		}
		out = append(out, f)
	}
	return out
}

const malwareText = "The version of this package has malicious code, or the complete package was made for an attack. If you have your own package with the same name, and it does not come from the public registry, this is a false alarm."

// addCompromise adds findings to a scan result and completes their rules.
func (n *Normalized) addCompromise(fs []Finding) {
	for _, f := range fs {
		r, ok := compromiseRules[f.Rule]
		if !ok {
			r = Rule{Title: fmt.Sprintf("Malicious code in %s (%s)", f.Pkg, ecosystems[f.Eco]), Description: malwareText, URL: "https://osv.dev/vulnerability/" + f.Rule,
				Resolution: "Stop the software that uses this package. Change all passwords and keys that it could read, from a different computer. Remove the package and build the image again without it."}
		}
		r.ID, r.Class = f.Rule, "compromise"
		if f.FP == "" {
			f.FP = strings.TrimSuffix(strings.Join([]string{f.Class, f.Rule, f.Pkg, f.Location}, "|"), "|")
		}
		// Bilgewatch makes strange names shorter and visible, so two of them can become equal.
		if slices.ContainsFunc(n.Findings, func(x Finding) bool { return x.Class == f.Class && x.FP == f.FP }) {
			continue
		}
		n.Findings, n.Rules[f.Rule] = append(n.Findings, f), r
	}
}

var tempDirs = regexp.MustCompile(`^/(tmp|var/tmp|dev/shm|run|var/run)/`)

// findings uses the path as the name of the package, so an exception can be for only one file.
func programFindings(p *docker.Programs) (out []Finding) {
	for _, x := range p.List {
		f := Finding{Class: "compromise", Rule: "IOC-001", Pkg: x.Path, Sev: sevMedium, Message: fmt.Sprintf("This program with %d kB is new in the container.", (x.Size+999)/1000)}
		switch {
		case x.Changed:
			f.Sev, f.Message = sevHigh, "The image has a different file with this name."
		case tempDirs.MatchString(x.Path):
			f.Sev, f.Message = sevHigh, f.Message+" It is in a folder for temporary files, and attackers often use these."
		case strings.HasPrefix(path.Base(x.Path), "."):
			f.Sev, f.Message = sevHigh, f.Message+" Its name makes it a hidden file."
		}
		out = append(out, f)
	}
	return out
}

func systemFindings(x *agent.Integrity) (out []Finding) {
	if x == nil {
		return nil
	}
	for _, f := range x.Changed {
		out = append(out, Finding{Class: "compromise", Rule: "IOC-002", Pkg: f.Path, Sev: sevHigh, Message: "The file is a part of the package " + f.Package + "."})
	}
	return out
}

// addHostChecks adds the two checks for the files of a host. A check without a result keeps its earlier findings.
func (n *Normalized) addHostChecks(system *agent.Integrity, signs []agent.Sign) (on []string) {
	var files, wrong []string
	unknown := false
	if system == nil {
		wrong, n.Missing = append(wrong, "The agent could not compare the system files with their packages."), append(n.Missing, "system")
	} else {
		on, files = append(on, "system"), system.Unread
		n.addCompromise(systemFindings(system))
		if system.More {
			n.Missing = append(n.Missing, "system")
			n.addNote(fmt.Sprintf("More than %d system files are different from their package.", docker.MaxChanged))
		}
	}
	if signs == nil {
		wrong, n.Missing = append(wrong, "The agent could not look for backdoors."), append(n.Missing, "compromise")
	} else {
		on = append(on, "compromise")
		n.addCompromise(signFindings(signs))
		for _, s := range signs {
			if s.Rule == agent.Unread && s.Name == "/etc" {
				wrong, n.Missing = append(wrong, "The service docker-proxy does not have the folder /etc, so Bilgewatch did not look for backdoors there. Use the current Compose file."), append(n.Missing, "compromise")
			} else if s.Rule == agent.Unread {
				files = append(files, s.Name)
			} else if agent.HostRules[s.Rule] == "" {
				unknown = true
			}
		}
	}
	many := system != nil && system.More
	n.keep = func(f Finding) bool {
		if f.Class != "compromise" {
			return false
		}
		if f.Rule == "IOC-002" {
			return many
		}
		return len(signs) >= agent.MaxSigns || slices.ContainsFunc(signs, func(s agent.Sign) bool {
			below := func(p string) bool { return p == s.Name || strings.HasPrefix(p, s.Name+"/") }
			return s.Rule == agent.Unread && (below(f.Location) || below(f.Pkg))
		})
	}
	if unknown {
		wrong, n.Missing = append(wrong, "The agent found a sign of an attack that this version of Bilgewatch does not know. Install the newest version."), append(n.Missing, "compromise")
	}
	if system == nil || signs == nil {
		wrong = append(wrong, "This is normal for some minutes after apt or dpkg worked. If the warning stays, read the log of the agent.")
	}
	if len(wrong) > 0 {
		n.Warning = strings.TrimSpace(n.Warning + " " + strings.Join(wrong, " "))
	}
	if len(files) > 0 {
		n.addNote("The agent must not read these files, so it did not examine them." + itemList(files, 20))
	}
	return on
}
