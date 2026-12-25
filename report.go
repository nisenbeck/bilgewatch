package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Reports can have hundreds of MB. For this reason the parser reads
// packages and vulnerabilities one by one and keeps only the necessary fields.

type rLayer struct{ DiffID string }

type rPackage struct {
	ID, Name, Version, Release, SrcName, FilePath string
	Epoch                                         int
	Licenses                                      []string
	Layer                                         rLayer
	Repository                                    struct{ Class string } // "third-party" if the package is not from the distribution.
}

type rVuln struct {
	VulnerabilityID, PkgID, PkgName, PkgPath, InstalledVersion, FixedVersion, Status string
	Severity, Title, Description, PrimaryURL, PublishedDate                          string
	References, CweIDs                                                               []string
	CVSS                                                                             map[string]cvssScore
	Layer                                                                            rLayer
	vendor                                                                           bool // See matchVendor.
}

type cvssScore struct {
	V2Score, V3Score, V40Score float64
	V3Vector, V40Vector        string
}

type rSecret struct {
	RuleID, Severity, Title, Category, Match string
	StartLine, EndLine                       int
	Layer                                    rLayer
}

type rMisconf struct {
	ID, Title, Description, Message, Resolution, Severity, PrimaryURL, Status string
	References                                                                []string
	CauseMetadata                                                             struct{ StartLine, EndLine int }
}

type rResult struct {
	Target, Class, Type string
	Packages            []rPackage
	Vulns               []rVuln
	Secrets             []rSecret
	Misconfs            []rMisconf
}

type rMetadata struct {
	Size int64
	OS   struct {
		Family, Name string
		EOSL         bool
	}
	ImageID     string
	DiffIDs     []string
	RepoDigests []string
	Layers      []struct {
		Size   int64
		DiffID string
	}
	ImageConfig struct {
		Created string `json:"created"`
		History []struct {
			Created   string `json:"created"`
			CreatedBy string `json:"created_by"`
			Empty     bool   `json:"empty_layer"`
		} `json:"history"`
	}
}

type Report struct {
	Metadata rMetadata
	Results  []rResult
}

func eachField(d *json.Decoder, f func(key string) error) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('{') {
		return fmt.Errorf("report: object expected, got %v", t)
	}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return err
		}
		if err := f(k.(string)); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func eachItem(d *json.Decoder, f func() error) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('[') {
		return fmt.Errorf("report: array expected, got %v", t)
	}
	for d.More() {
		if err := f(); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func appendItem[T any](d *json.Decoder, list *[]T) error {
	return eachItem(d, func() error {
		var v T
		if err := d.Decode(&v); err != nil {
			return err
		}
		*list = append(*list, v)
		return nil
	})
}

func skip(d *json.Decoder) error { var x json.RawMessage; return d.Decode(&x) }

func parseReport(r io.Reader) (*Report, error) {
	rep, d := &Report{}, json.NewDecoder(r)
	err := eachField(d, func(k string) error {
		switch k {
		case "Metadata":
			return d.Decode(&rep.Metadata)
		case "Results":
			return eachItem(d, func() error {
				var res rResult
				err := eachField(d, func(k string) error {
					switch k {
					case "Target":
						return d.Decode(&res.Target)
					case "Class":
						return d.Decode(&res.Class)
					case "Type":
						return d.Decode(&res.Type)
					case "Packages":
						return appendItem(d, &res.Packages)
					case "Vulnerabilities":
						return appendItem(d, &res.Vulns)
					case "Secrets":
						return appendItem(d, &res.Secrets)
					case "Misconfigurations":
						return appendItem(d, &res.Misconfs)
					}
					return skip(d)
				})
				rep.Results = append(rep.Results, res)
				return err
			})
		}
		return skip(d)
	})
	return rep, err
}

// ---- Normalized findings ----

const (
	sevUnknown = iota
	sevLow
	sevMedium
	sevHigh
	sevCritical
)

func sevNum(s string) int {
	return max(0, slices.Index([]string{"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}, s))
}

type Finding struct {
	FP, Class, Rule, Pkg, Eco, Installed, Fixed, Status, Location, Message, Layer string
	Sev                                                                           int
}

type Rule struct {
	ID, Class, Title, Description, Resolution, URL, CWE, Published string
	Weak                                                           bool // A better text can be in the database.
	Refs                                                           []string
	CVSS                                                           float64
	Vector                                                         string // How an attacker gets to the problem: N, A, L or P. See vectorOf.
}

type Package struct{ Name, Version, Eco, Location, Licenses, Layer, Src string }

type Normalized struct {
	Findings []Finding
	Rules    map[string]Rule
	Packages []Package
	Note     string
	Warning  string
	Missing  []string // These checks were not possible.
	// keep is true for an earlier finding in a place that the check did not examine. It stays open.
	keep func(Finding) bool
}

var (
	kernelRelease = regexp.MustCompile(`\d+\.\d+\.\d+(-\d+|\+[a-z]+\d+([.+]\d+)*)`) // 6.8.0-90, and 6.12.122+deb13 since Debian 13
	kernelSource  = regexp.MustCompile(`^(linux|kernel)(-headers|-hwe.*|-signed.*|-latest|-\d.*)?$`)
)

// inactiveKernel tells if a package comes from the kernel source but is not the kernel that runs.
// A container always uses the kernel of the host, so for an image running is empty
// and all kernel packages (usually only headers) are inactive.
func inactiveKernel(pkg, src, running string) bool {
	if !kernelSource.MatchString(src) {
		return false
	}
	want := kernelRelease.FindString(running)
	return running == "" || !strings.HasSuffix(pkg, "-"+running) && (want == "" || kernelRelease.FindString(pkg) != want)
}

func (p rPackage) fullVersion() string {
	v := p.Version
	if p.Release != "" {
		v += "-" + p.Release
	}
	if p.Epoch > 0 {
		v = fmt.Sprintf("%d:%s", p.Epoch, v)
	}
	return v
}

// normalize merges findings that have the same cause: one CVE in one source package
// is one finding, also if the source package has many binary packages.
// runningKernel is only set for a host scan.
func normalize(rep *Report, runningKernel string) Normalized {
	n := Normalized{Rules: map[string]Rule{}}
	idx := map[string]int{}
	versions, places := map[string][]string{}, map[string][]string{}
	add := func(f Finding, version, place string) {
		f.FP = strings.Join([]string{f.Class, f.Rule, f.Pkg, f.Eco, f.Location}, "|")
		i, ok := idx[f.FP]
		if !ok {
			i = len(n.Findings)
			idx[f.FP] = i
			n.Findings = append(n.Findings, f)
		}
		g := &n.Findings[i]
		g.Sev = max(g.Sev, f.Sev)
		if g.Fixed == "" && f.Fixed != "" {
			g.Fixed, g.Status = f.Fixed, f.Status
		}
		if version != "" && !slices.Contains(versions[f.FP], version) {
			versions[f.FP] = append(versions[f.FP], version)
		}
		if place != "" && !slices.Contains(places[f.FP], place) {
			places[f.FP] = append(places[f.FP], place)
		}
	}
	skipped := map[string]bool{}
	for _, res := range rep.Results {
		osPkgs := res.Class == "os-pkgs"
		loc := res.Target
		if osPkgs {
			loc = "" // The target text has the OS version. It must not change the fingerprint.
		}
		byID := map[string]rPackage{}
		for _, p := range res.Packages {
			byID[cmp.Or(p.ID, p.Name+"@"+p.Version)] = p
			src := cmp.Or(p.SrcName, p.Name)
			n.Packages = append(n.Packages, Package{p.Name, p.fullVersion(), res.Type, cmp.Or(p.FilePath, loc), strings.Join(p.Licenses, ", "), p.Layer.DiffID, src})
		}
		for _, v := range res.Vulns {
			pkg := v.PkgName
			if osPkgs {
				src := byID[v.PkgID].SrcName
				if inactiveKernel(v.PkgName, cmp.Or(src, v.PkgName), runningKernel) {
					skipped[v.VulnerabilityID] = true
					continue
				}
				pkg = cmp.Or(src, pkg)
			}
			place := v.PkgPath
			if osPkgs {
				place = v.PkgName
			}
			add(Finding{Class: "vuln", Rule: v.VulnerabilityID, Pkg: pkg, Eco: res.Type, Fixed: v.FixedVersion, Status: v.Status,
				Sev: sevNum(v.Severity), Location: loc, Layer: v.Layer.DiffID}, v.InstalledVersion, place)
			if _, ok := n.Rules[v.VulnerabilityID]; !ok {
				score, vector := 0.0, ""
				for _, s := range v.CVSS {
					score = max(score, s.V3Score, s.V40Score)
					vector = widest(vector, vectorOf(s.V3Vector), vectorOf(s.V40Vector))
				}
				n.Rules[v.VulnerabilityID] = Rule{ID: v.VulnerabilityID, Class: "vuln", Title: v.Title, Description: v.Description,
					URL: v.PrimaryURL, Refs: v.References, CWE: strings.Join(v.CweIDs, ", "), CVSS: score, Vector: vector, Published: v.PublishedDate, Weak: res.Type == ecoBinary || v.vendor}
			}
		}
		for _, s := range res.Secrets {
			line := ""
			if s.StartLine > 0 {
				line = fmt.Sprintf("line %d", s.StartLine)
			}
			// Trivy masks the secret in Match.
			add(Finding{Class: "secret", Rule: s.RuleID, Sev: sevNum(s.Severity), Location: loc, Message: s.Match, Layer: s.Layer.DiffID}, "", line)
			n.Rules[s.RuleID] = Rule{ID: s.RuleID, Class: "secret", Title: s.Title,
				Description: "Trivy found a possible secret of the category " + s.Category + ".",
				Resolution:  "Make sure that the secret is not valid. If it is valid, revoke it. Then remove it from the file and rebuild the image. A deleted file stays in the earlier layer."}
		}
		if res.Class == "config" && res.Type == "dockerfile" && rep.Metadata.ImageID != "" {
			loc = "Image configuration"
		}
		for _, m := range res.Misconfs {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			line := ""
			if m.CauseMetadata.StartLine > 0 {
				line = fmt.Sprintf("line %d", m.CauseMetadata.StartLine)
			}
			add(Finding{Class: "misconfig", Rule: m.ID, Eco: res.Type, Sev: sevNum(m.Severity), Location: loc, Message: m.Message}, "", line)
			n.Rules[m.ID] = Rule{ID: m.ID, Class: "misconfig", Title: m.Title, Description: m.Description, Resolution: m.Resolution, URL: m.PrimaryURL, Refs: m.References}
		}
	}
	for i := range n.Findings {
		f := &n.Findings[i]
		f.Installed = joinMax(versions[f.FP], 5)
		p := places[f.FP]
		switch {
		case len(p) == 0 || (len(p) == 1 && p[0] == f.Pkg && f.Eco != ecoBinary):
		case f.Eco == ecoBinary:
			f.Message = "Files: " + joinMax(p, 5)
		case f.Class == "vuln" && f.Location == "":
			f.Message = "Binary packages: " + joinMax(p, 8)
		case f.Class == "vuln":
			f.Message = joinMax(p, 5)
		default:
			f.Message = strings.TrimSuffix(joinMax(p, 8)+": "+f.Message, ": ") // An agent does not send the text of a secret.
		}
	}
	if len(skipped) > 0 {
		n.Note = fmt.Sprintf("%d kernel CVEs are not in the findings. They come from kernel header packages. A container uses the kernel of the host.", len(skipped))
		if runningKernel != "" {
			n.Note = fmt.Sprintf("%d CVEs of kernel packages that do not run are not in the findings. The kernel that runs is %s. This command removes old kernels:\n$ apt-get autoremove --purge", len(skipped), runningKernel)
		}
	}
	return n
}

// addNote adds a text for the target page. The page shows each one separately.
func (n *Normalized) addNote(s string) {
	n.Note = strings.TrimSpace(n.Note + "\n\n" + s)
}

// itemList is a part of a note. The page shows it as a list, because names are hard to find in a text.
func itemList(s []string, n int) string {
	out := ""
	for i, x := range s {
		if i == n {
			return out + fmt.Sprintf("\n- +%d more", len(s)-n)
		}
		out += "\n- " + strings.ReplaceAll(x, "\n", " ")
	}
	return out
}

func joinMax(s []string, n int) string {
	if len(s) > n {
		return strings.Join(s[:n], ", ") + fmt.Sprintf(" (+%d more)", len(s)-n)
	}
	return strings.Join(s, ", ")
}

// ownTexts replaces the texts of a report from another host. All hosts share the rules, and one host must not write a
// recommendation for the others. The message of a finding stays, because only its host shows it.
func (n *Normalized) ownTexts() {
	for id, r := range n.Rules {
		if r.Class == "vuln" {
			continue // This server makes these texts itself.
		}
		r.Weak = true // The text of this server is better.
		switch r.Class {
		case "secret":
			r.Title, r.Description = "Possible secret: "+id, "Trivy found a possible secret."
		case "misconfig":
			r.Title, r.Description, r.Resolution = "Unsafe setting: "+id, "Trivy found an unsafe setting in an image or a file.", ""
			r.URL = "https://avd.aquasec.com/misconfig/" + strings.ToLower(id)
		}
		n.Rules[id] = r
	}
}
