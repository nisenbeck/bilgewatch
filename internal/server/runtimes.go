package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/scan"
)

// Trivy reads package databases. Official images often contain programs without a package,
// for example PHP, Node.js or Redis. Syft finds these programs and Grype finds their CVEs.

const ecoBinary = "binary"

type grypeVuln struct {
	ID, Severity, Description, DataSource string
	URLs                                  []string
	CVSS                                  []struct {
		Version, Vector string
		Metrics         struct{ BaseScore float64 }
	}
	Fix struct {
		Versions []string
		State    string
	}
}

type grypeReport struct {
	Matches []struct {
		Vulnerability          grypeVuln
		RelatedVulnerabilities []grypeVuln
		Artifact               scan.SyftArtifact
	}
}

// programFile is the place of the program list. A registry can send wrong layers for a known image ID.
// For this reason, the list of a registry image is only for its own target.
func (a *App) programFile(id int64, kind, imageID string) string {
	f := a.runner().SbomPath(imageID)
	if isRemote(kind) {
		return filepath.Join(filepath.Dir(f), fmt.Sprintf("remote-%d-%s", id, filepath.Base(f)))
	}
	return f
}

func (a *App) listPrograms(ctx context.Context, tmp string, t target, imageID string) (string, error) {
	if imageID == "" {
		return "", errors.New("the image has no ID")
	}
	file := a.programFile(t.ID, t.Kind, imageID)
	if isRemote(t.Kind) { // Syft pulls the tag again and can get a different image.
		return file, a.runner().ListPrograms(ctx, tmp, "registry:"+t.Name, file, imageID)
	}
	return file, a.runner().ListPrograms(ctx, tmp, "docker:"+imageID, file, "")
}

// matchPrograms returns the programs and their CVEs as one more result of the report.
func (a *App) matchPrograms(ctx context.Context, tmp, sbom string) (scan.Result, error) {
	res := scan.Result{Class: "lang-pkgs", Type: ecoBinary}
	b, err := os.ReadFile(sbom)
	if err != nil {
		return res, err
	}
	var doc struct{ Artifacts []scan.SyftArtifact }
	if err := json.Unmarshal(b, &doc); err != nil {
		return res, err
	}
	for _, p := range doc.Artifacts {
		res.Packages = append(res.Packages, scan.Package{ID: p.Name + "@" + p.Version, Name: runtimeName(p.Name), Version: p.Version, FilePath: p.Path(), Layer: p.Layer()})
	}
	if len(doc.Artifacts) == 0 {
		return res, nil
	}
	out := filepath.Join(tmp, "grype.json")
	if err := a.runner().Tool(ctx, tmp, "grype", "sbom:"+sbom, "--output", "json", "--file", out); err != nil {
		a.cleanGrype()
		return res, err
	}
	f, err := os.Open(out)
	if err != nil {
		return res, err
	}
	defer f.Close()
	res.Vulns, err = parseGrype(f)
	return res, err
}

// cleanGrype deletes parts of the database that a stopped download left. Each one can have 3 GB.
func (a *App) cleanGrype() {
	parts, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "grype", "grype-db-download*"))
	for _, p := range parts {
		os.RemoveAll(p)
	}
}

// runtimeName joins the parts of one program, for example the CLI and the Apache module of PHP.
func runtimeName(n string) string {
	switch n {
	case "php-cli", "php-fpm", "php-cgi", "libphp":
		return "php"
	}
	return n
}

func parseGrype(r io.Reader) ([]scan.Vuln, error) {
	var rep grypeReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return nil, err
	}
	var out []scan.Vuln
	for _, m := range rep.Matches {
		v := m.Vulnerability
		id, desc, vector, score := v.ID, v.Description, "", 0.0
		refs := append([]string{}, v.URLs...)
		for _, x := range append([]grypeVuln{v}, m.RelatedVulnerabilities...) {
			// Trivy, KEV and EPSS use the CVE number.
			if !strings.HasPrefix(id, "CVE-") && strings.HasPrefix(x.ID, "CVE-") {
				id = x.ID
			}
			if desc == "" {
				desc = x.Description
			}
			for _, c := range x.CVSS {
				if !strings.HasPrefix(c.Version, "2") {
					score = max(score, c.Metrics.BaseScore)
					if widest(vectorOf(vector), vectorOf(c.Vector)) != vectorOf(vector) {
						vector = c.Vector
					}
				}
			}
		}
		o := scan.Vuln{VulnerabilityID: id, PkgID: m.Artifact.Name + "@" + m.Artifact.Version, PkgName: runtimeName(m.Artifact.Name), PkgPath: m.Artifact.Path(),
			InstalledVersion: m.Artifact.Version, FixedVersion: strings.Join(v.Fix.Versions, ", "), Status: v.Fix.State,
			Severity: strings.ToUpper(v.Severity), Title: firstSentence(desc), Description: desc, PrimaryURL: v.DataSource, References: refs, Layer: m.Artifact.Layer(),
			CVSS: map[string]scan.CVSSScore{"nvd": {V3Score: score, V3Vector: vector}}}
		if o.Severity == "NEGLIGIBLE" {
			o.Severity = "LOW"
		}
		out = append(out, o)
	}
	return out, nil
}

// ---- Packages from the maker ----

// Some images and servers get nginx, PostgreSQL and other programs from the package source of the maker. Trivy
// only has the data of the distribution, and it finds nothing for these packages. Grype compares the version of the
// program with the general CVE data. This is not correct for a package of the distribution, because
// the distribution puts fixes into old versions.
var (
	nginxOrg = regexp.MustCompile(`^\d+(\.\d+)+-\d+~[a-z]+$`) // 1.31.7-1~trixie. Debian has 1.26.3-3+deb13u12.

	// 3.14.11-0 is from Docker. The packages of Debian in these images are like 3.5.10-1~deb13u1+dhi1.
	dhiOwn     = regexp.MustCompile(`^\d+(\.\d+)+-\d+(\+dhi)?$`)
	dhiRebuilt = regexp.MustCompile(`\+dhi\d+$`)
	// The release series in the name of a package, for example "python-3.14" or "php7.4-common"
	nameSeries = regexp.MustCompile(`(?:-|^php)(\d+(?:\.\d+)?)(?:-server|-common)?$`)
	// 7.4.33-14+ubuntu22.04.1+deb.sury.org+1 and 8.3.14-1+0~20241121.57+debian12~1.gbp1e8ff5
	sury = regexp.MustCompile(`\+deb\.sury\.org|\+0~\d{8}\.`)
	// 6:7.2.4-1rl1~jammy1. Debian has 5:7.0.15-1~deb12u5.
	redisIO    = regexp.MustCompile(`-\d+rl\d+~`)
	anyVersion = regexp.MustCompile(``)
	// Debian and Ubuntu do not have the package. Other distributions have their own one, for example Rocky Linux has Grafana.
	notInDebian = regexp.MustCompile(``)
	// Only the source of the package tells that it is from the maker. An image has no list of the sources.
	noVersion = regexp.MustCompile(`$^`)
	// InfluxData uses 1.11.8-2, and Debian has 1.6.7~rc0-1.
	influxData = regexp.MustCompile(`^\d+\.\d+\.\d+-\d+$`)

	vendorPackages = []struct {
		name, version *regexp.Regexp
		products      []string // The names in the CVE data
	}{
		{regexp.MustCompile(`^nginx$`), nginxOrg, []string{"f5:nginx"}},
		{regexp.MustCompile(`^postgresql-\d+$`), regexp.MustCompile(`\.pgdg`), []string{"postgresql:postgresql"}},
		{regexp.MustCompile(`^mariadb-server$`), regexp.MustCompile(`\+maria`), []string{"mariadb:mariadb"}},
		{regexp.MustCompile(`^docker-ce$`), anyVersion, []string{"docker:docker", "mobyproject:moby"}},
		{regexp.MustCompile(`^containerd\.io$`), anyVersion, []string{"linuxfoundation:containerd"}},
		{regexp.MustCompile(`^nodejs$`), regexp.MustCompile(`nodesource`), []string{"nodejs:node.js"}},
		// Each version of PHP has many packages with the same version. All of them need this one.
		{regexp.MustCompile(`^php\d+\.\d+-common$`), sury, []string{"php:php"}},
		{regexp.MustCompile(`^apache2-bin$`), sury, []string{"apache:http_server"}},
		{regexp.MustCompile(`^nginx$`), sury, []string{"f5:nginx"}},
		{regexp.MustCompile(`^mysql-community-server$`), anyVersion, []string{"oracle:mysql"}},
		{regexp.MustCompile(`^redis-server$`), redisIO, []string{"redis:redis"}},
		{regexp.MustCompile(`^mongodb-org-server$`), notInDebian, []string{"mongodb:mongodb"}},
		{regexp.MustCompile(`^elasticsearch$`), notInDebian, []string{"elastic:elasticsearch"}},
		{regexp.MustCompile(`^kibana$`), notInDebian, []string{"elastic:kibana"}},
		{regexp.MustCompile(`^grafana(-enterprise)?$`), notInDebian, []string{"grafana:grafana"}},
		{regexp.MustCompile(`^gitlab-[ce]e$`), notInDebian, []string{"gitlab:gitlab"}},
		{regexp.MustCompile(`^jenkins$`), notInDebian, []string{"jenkins:jenkins"}},
		{regexp.MustCompile(`^kubelet$`), notInDebian, []string{"kubernetes:kubernetes"}},
		{regexp.MustCompile(`^haproxy$`), noVersion, []string{"haproxy:haproxy"}},
		{regexp.MustCompile(`^rabbitmq-server$`), noVersion, []string{"vmware:rabbitmq"}},
		{regexp.MustCompile(`^zabbix-server-(mysql|pgsql)$`), noVersion, []string{"zabbix:zabbix"}},
		{regexp.MustCompile(`^icinga2-bin$`), noVersion, []string{"icinga:icinga"}},
		{regexp.MustCompile(`^vault$`), noVersion, []string{"hashicorp:vault"}},
		{regexp.MustCompile(`^consul$`), noVersion, []string{"hashicorp:consul"}},
		{regexp.MustCompile(`^caddy$`), noVersion, []string{"caddyserver:caddy"}},
		// The hardened images of Docker (DHI) have packages of Debian, but their main program is a package of Docker.
		{regexp.MustCompile(`^python-\d+\.\d+$`), dhiOwn, []string{"python:python"}},
		{regexp.MustCompile(`^nodejs-\d+$`), dhiOwn, []string{"nodejs:node.js"}},
		{regexp.MustCompile(`^nginx-(mainline|stable)$`), dhiOwn, []string{"f5:nginx"}},
		{regexp.MustCompile(`^postgresql-\d+$`), regexp.MustCompile(`^[\d.]+-\d+\+dhi$`), []string{"postgresql:postgresql"}},
		{regexp.MustCompile(`^redis-[\d.]+-server$`), dhiOwn, []string{"redis:redis"}},
		{regexp.MustCompile(`^valkey-[\d.]+-server$`), dhiOwn, []string{"lfprojects:valkey"}},
		{regexp.MustCompile(`^php-\d+\.\d+$`), dhiOwn, []string{"php:php"}},
		{regexp.MustCompile(`^mariadb-\d+\.\d+$`), dhiOwn, []string{"mariadb:mariadb"}},
		{regexp.MustCompile(`^httpd$`), dhiOwn, []string{"apache:http_server"}},
		{regexp.MustCompile(`^haproxy-\d+\.\d+$`), dhiOwn, []string{"haproxy:haproxy"}},
	}
	plainVersion = regexp.MustCompile(`^(?:\d+:)?(\d+(?:\.\d+)+)`)
)

// The CVE data gives these to all versions of PostgreSQL and Redis, but they are problems of the packages from Debian.
var onlyDebian = []string{"CVE-2017-8806", "CVE-2022-0543"}

func vendorProducts(p scan.Package, system string) []string {
	for _, v := range vendorPackages {
		if v.name.MatchString(p.Name) && (p.Repository.Class == "third-party" || v.version.MatchString(p.FullVersion()) && (v.version != notInDebian || system == "debian" || system == "ubuntu")) {
			return v.products
		}
	}
	return nil
}

// dataMissing tells that a package is from its maker, and that the CVE data has nothing for it. Trivy looks at the
// name of the maker in the package, and it thinks that Checkmk and InfluxDB are from the distribution.
func dataMissing(p scan.Package) bool {
	return strings.HasPrefix(p.Name, "check-mk-") || (p.Name == "influxdb" || p.Name == "influxdb2") && influxData.MatchString(p.FullVersion())
}

// dropWrongData removes the findings that compare a package of its maker with the data of the distribution.
func dropWrongData(rep *scan.Report) {
	for i := range rep.Results {
		r := &rep.Results[i]
		if r.Class != "os-pkgs" {
			continue
		}
		wrong := map[string]bool{}
		for _, p := range r.Packages {
			if p.Repository.Class == "third-party" || dataMissing(p) || vendorProducts(p, r.Type) != nil {
				wrong[p.Name] = true
			}
		}
		r.Vulns = slices.DeleteFunc(r.Vulns, func(v scan.Vuln) bool { return wrong[v.PkgName] })
	}
}

// matchVendor adds the CVEs of packages from the maker to the packages of the system.
func (a *App) matchVendor(ctx context.Context, tmp string, rep *scan.Report) error {
	type component struct {
		Type    string `json:"type"`
		Ref     string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		CPE     string `json:"cpe"`
	}
	type place struct {
		result int
		pkg    scan.Package
	}
	var list []component
	places := map[string]place{}
	for i, res := range rep.Results {
		if res.Class != "os-pkgs" {
			continue
		}
		for _, p := range res.Packages {
			v := plainVersion.FindStringSubmatch(p.FullVersion())
			if v == nil {
				continue
			}
			for _, product := range vendorProducts(p, res.Type) {
				list = append(list, component{"application", fmt.Sprint(len(list)), p.Name, v[1], "cpe:2.3:a:" + product + ":" + v[1] + ":*:*:*:*:*:*:*"})
				places[p.Name] = place{i, p}
			}
		}
	}
	if len(list) == 0 {
		return nil
	}
	in, out := filepath.Join(tmp, "vendor.json"), filepath.Join(tmp, "vendor-cves.json")
	b, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": list})
	if err != nil {
		return err
	}
	if err := os.WriteFile(in, b, 0o600); err != nil {
		return err
	}
	if err := a.runner().Tool(ctx, tmp, "grype", "sbom:"+in, "--output", "json", "--file", out); err != nil {
		a.cleanGrype()
		return err
	}
	f, err := os.Open(out)
	if err != nil {
		return err
	}
	defer f.Close()
	vulns, err := parseGrype(f)
	if err != nil {
		return err
	}
	for _, v := range vulns {
		at, ok := places[v.PkgName]
		if !ok || slices.Contains(onlyDebian, v.VulnerabilityID) {
			continue
		}
		v.FixedVersion = nextFix(v.InstalledVersion, v.FixedVersion)
		if s := nameSeries.FindStringSubmatch(v.PkgName); s != nil && v.FixedVersion != "" && !strings.HasPrefix(v.FixedVersion, s[1]+".") {
			v.FixedVersion, v.Status = "", "fixed in "+v.FixedVersion+", not in the series "+s[1] // See noSource.
		}
		v.PkgID, v.PkgPath, v.InstalledVersion, v.Layer, v.Vendor = cmp.Or(at.pkg.ID, at.pkg.Name+"@"+at.pkg.Version), "", at.pkg.FullVersion(), at.pkg.Layer, true
		rep.Results[at.result].Vulns = append(rep.Results[at.result].Vulns, v)
	}
	return nil
}

// nextFix selects the lowest fixed version that is higher than the installed one: each release series has its own.
func nextFix(installed, fixed string) string {
	best := ""
	for _, v := range strings.Split(fixed, ", ") {
		if agent.CompareDeb(v, installed) > 0 && (best == "" || agent.CompareDeb(v, best) < 0) {
			best = v
		}
	}
	return best
}

// notChecked returns the packages for which no scanner has data.
func notChecked(rep *scan.Report, vendors bool) (out []string) {
	for _, res := range rep.Results {
		if res.Class != "os-pkgs" {
			continue
		}
		dhi := slices.ContainsFunc(res.Packages, func(p scan.Package) bool { return dhiRebuilt.MatchString(p.FullVersion()) })
		checked := map[string]bool{} // For example, the modules of nginx with the same version are parts of nginx.
		for _, p := range res.Packages {
			if vendors && vendorProducts(p, res.Type) != nil {
				checked[p.FullVersion()] = true
			}
		}
		for _, p := range res.Packages {
			known := vendorProducts(p, res.Type) != nil
			foreign := known || p.Repository.Class == "third-party" || dataMissing(p) || dhi && dhiOwn.MatchString(p.FullVersion())
			if !foreign || checked[p.FullVersion()] {
				continue
			}
			if s := cmp.Or(p.SrcName, p.Name) + " " + p.FullVersion(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}

func firstSentence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > 140 {
		s = strings.TrimSpace(string(r[:140])) + "..."
	}
	return s
}

// source tells which scanner reports a finding. A scan only resolves findings of its own scanners.
func source(class, eco, rule string) string {
	if rule == "IOC-002" {
		return "system" // One of the two checks of a host can fail. The findings of the other must not change then.
	}
	if class == "vuln" && eco == ecoBinary {
		return "runtime"
	}
	return class
}

func csvHas(list, x string) bool { return slices.Contains(strings.Split(list, ","), x) }
