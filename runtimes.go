package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Trivy reads package databases. Official images often contain programs without a package,
// for example PHP, Node.js or Redis. Syft finds these programs and Grype finds their CVEs.

const ecoBinary = "binary"

// The OS catalogers are necessary: Syft uses them to drop programs that belong to a package.
var syftCatalogers = "dpkg-db-cataloger,apk-db-cataloger,rpm-db-cataloger,binary-classifier-cataloger,php-interpreter-cataloger"

type syftArtifact struct {
	Name, Version, Type string
	Locations           []struct {
		Path    string `json:"path"`
		LayerID string `json:"layerID"`
	}
}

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
		Artifact               syftArtifact
	}
}

func (a *App) sbomPath(imageID string) string {
	id := strings.TrimPrefix(imageID, "sha256:")
	return filepath.Join(a.cfg.DataDir, "sbom", filepath.Base(id)+".json")
}

// listPrograms returns the file with the programs without a package.
// programFile is the place of the program list. A registry can send wrong layers for a known image ID.
// For this reason, the list of a registry image is only for its own target.
func (a *App) programFile(id int64, kind, imageID string) string {
	f := a.sbomPath(imageID)
	if isRemote(kind) {
		return filepath.Join(filepath.Dir(f), fmt.Sprintf("remote-%d-%s", id, filepath.Base(f)))
	}
	return f
}

// The SBOM of an image never changes. For this reason Syft reads each image only once.
func (a *App) listPrograms(ctx context.Context, tmp string, t target, imageID string) (string, error) {
	if imageID == "" {
		return "", errors.New("the image has no ID")
	}
	sbom := a.programFile(t.ID, t.Kind, imageID)
	if _, err := os.Stat(sbom); err != nil {
		src := "docker:" + imageID
		if isRemote(t.Kind) {
			src = "registry:" + t.Name
		}
		full := filepath.Join(tmp, "syft.json")
		read := func() error {
			return a.runTool(ctx, tmp, "syft", "scan", src, "--override-default-catalogers", syftCatalogers, "--select-catalogers", "-file", "--output", "json="+full)
		}
		err := read()
		if err != nil && ctx.Err() == nil {
			time.Sleep(5 * time.Second) // For example, the socket proxy starts again after an update.
			err = read()
		}
		if err != nil {
			return "", err
		}
		want := ""
		if isRemote(t.Kind) {
			want = imageID // Syft pulls the tag again and can get a different image.
		}
		if err := keepBinaries(full, sbom, want); err != nil {
			return "", err
		}
	}
	return sbom, nil
}

// matchPrograms returns the programs and their CVEs as one more result of the report.
func (a *App) matchPrograms(ctx context.Context, tmp, sbom string) (rResult, error) {
	res := rResult{Class: "lang-pkgs", Type: ecoBinary}
	b, err := os.ReadFile(sbom)
	if err != nil {
		return res, err
	}
	var doc struct{ Artifacts []syftArtifact }
	if err := json.Unmarshal(b, &doc); err != nil {
		return res, err
	}
	for _, p := range doc.Artifacts {
		res.Packages = append(res.Packages, rPackage{ID: p.Name + "@" + p.Version, Name: runtimeName(p.Name), Version: p.Version, FilePath: p.path(), Layer: p.layer()})
	}
	if len(doc.Artifacts) == 0 {
		return res, nil
	}
	out := filepath.Join(tmp, "grype.json")
	if err := a.runTool(ctx, tmp, "grype", "sbom:"+sbom, "--output", "json", "--file", out); err != nil {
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

func (p syftArtifact) path() string {
	if len(p.Locations) == 0 {
		return ""
	}
	return p.Locations[0].Path
}

func (p syftArtifact) layer() rLayer {
	if len(p.Locations) == 0 {
		return rLayer{}
	}
	return rLayer{p.Locations[0].LayerID}
}

// runtimeName joins the parts of one program, for example the CLI and the Apache module of PHP.
func runtimeName(n string) string {
	switch n {
	case "php-cli", "php-fpm", "php-cgi", "libphp":
		return "php"
	}
	return n
}

// keepBinaries copies an SBOM, but only with the programs that have no package.
// If imageID is set, the SBOM must be from this image.
func keepBinaries(src, dst, imageID string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	var from struct {
		Metadata struct {
			ImageID string `json:"imageID"`
		} `json:"metadata"`
	}
	if imageID != "" {
		if err := json.Unmarshal(doc["source"], &from); err != nil {
			return err
		}
		if from.Metadata.ImageID != imageID {
			return errors.New("the registry sent a different image during the scan. Scan the image again")
		}
	}
	var all []json.RawMessage
	if err := json.Unmarshal(doc["artifacts"], &all); err != nil {
		return err
	}
	keep := []json.RawMessage{}
	for _, x := range all {
		var p syftArtifact
		if err := json.Unmarshal(x, &p); err != nil {
			return err
		}
		if p.Type == "binary" && p.Version != "" {
			keep = append(keep, x)
		}
	}
	// The configuration of the image has environment variables and build arguments, and nobody needs it here.
	var source map[string]json.RawMessage
	if err := json.Unmarshal(doc["source"], &source); err != nil {
		return err
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(source["metadata"], &meta) == nil {
		for k := range meta {
			if !slices.Contains([]string{"userInput", "imageID", "manifestDigest", "mediaType", "tags", "imageSize", "layers", "repoDigests", "architecture", "os"}, k) {
				delete(meta, k)
			}
		}
		source["metadata"], _ = json.Marshal(meta)
	}
	doc["source"], _ = json.Marshal(source)
	delete(doc, "descriptor") // The settings of Syft
	doc["artifacts"], _ = json.Marshal(keep)
	doc["artifactRelationships"], doc["files"] = json.RawMessage("[]"), json.RawMessage("[]")
	if b, err = json.Marshal(doc); err != nil {
		return err
	}
	if err := os.WriteFile(dst+".part", b, 0o600); err != nil {
		return err
	}
	return os.Rename(dst+".part", dst)
}

func parseGrype(r io.Reader) ([]rVuln, error) {
	var rep grypeReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return nil, err
	}
	var out []rVuln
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
		o := rVuln{VulnerabilityID: id, PkgID: m.Artifact.Name + "@" + m.Artifact.Version, PkgName: runtimeName(m.Artifact.Name), PkgPath: m.Artifact.path(),
			InstalledVersion: m.Artifact.Version, FixedVersion: strings.Join(v.Fix.Versions, ", "), Status: v.Fix.State,
			Severity: strings.ToUpper(v.Severity), Title: firstSentence(desc), Description: desc, PrimaryURL: v.DataSource, References: refs, Layer: m.Artifact.layer(),
			CVSS: map[string]cvssScore{"nvd": {V3Score: score, V3Vector: vector}}}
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
	// The release series in the name of a package, for example "python-3.14"
	nameSeries = regexp.MustCompile(`-(\d+(?:\.\d+)?)(?:-server)?$`)
	// InfluxData uses 1.11.8-2, and Debian has 1.6.7~rc0-1.
	influxData = regexp.MustCompile(`^\d+\.\d+\.\d+-\d+$`)

	vendorPackages = []struct {
		name, version *regexp.Regexp
		products      []string // The names in the CVE data
	}{
		{regexp.MustCompile(`^nginx$`), nginxOrg, []string{"f5:nginx"}},
		{regexp.MustCompile(`^postgresql-\d+$`), regexp.MustCompile(`\.pgdg`), []string{"postgresql:postgresql"}},
		{regexp.MustCompile(`^mariadb-server$`), regexp.MustCompile(`\+maria`), []string{"mariadb:mariadb"}},
		{regexp.MustCompile(`^docker-ce$`), regexp.MustCompile(``), []string{"docker:docker", "mobyproject:moby"}},
		{regexp.MustCompile(`^containerd\.io$`), regexp.MustCompile(``), []string{"linuxfoundation:containerd"}},
		{regexp.MustCompile(`^nodejs$`), regexp.MustCompile(`nodesource`), []string{"nodejs:node.js"}},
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

// The CVE data gives this one to all versions of PostgreSQL, but it is a problem of a script from Debian.
const notPostgres = "CVE-2017-8806"

func vendorProducts(p rPackage) []string {
	for _, v := range vendorPackages {
		if v.name.MatchString(p.Name) && v.version.MatchString(p.fullVersion()) {
			return v.products
		}
	}
	return nil
}

// dataMissing tells that a package is from its maker, and that the CVE data has nothing for it. Trivy looks at the
// name of the maker in the package, and it thinks that Checkmk and InfluxDB are from the distribution.
func dataMissing(p rPackage) bool {
	return strings.HasPrefix(p.Name, "check-mk-") || (p.Name == "influxdb" || p.Name == "influxdb2") && influxData.MatchString(p.fullVersion())
}

// dropWrongData removes the findings that compare a package of its maker with the data of the distribution.
func dropWrongData(rep *Report) {
	for i := range rep.Results {
		r := &rep.Results[i]
		if r.Class != "os-pkgs" {
			continue
		}
		wrong := map[string]bool{}
		for _, p := range r.Packages {
			if p.Repository.Class == "third-party" || dataMissing(p) || vendorProducts(p) != nil {
				wrong[p.Name] = true
			}
		}
		r.Vulns = slices.DeleteFunc(r.Vulns, func(v rVuln) bool { return wrong[v.PkgName] })
	}
}

// matchVendor adds the CVEs of packages from the maker to the packages of the system.
func (a *App) matchVendor(ctx context.Context, tmp string, rep *Report) error {
	type component struct {
		Type    string `json:"type"`
		Ref     string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		CPE     string `json:"cpe"`
	}
	type place struct {
		result int
		pkg    rPackage
	}
	var list []component
	places := map[string]place{}
	for i, res := range rep.Results {
		if res.Class != "os-pkgs" {
			continue
		}
		for _, p := range res.Packages {
			v := plainVersion.FindStringSubmatch(p.fullVersion())
			if v == nil {
				continue
			}
			for _, product := range vendorProducts(p) {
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
	if err := a.runTool(ctx, tmp, "grype", "sbom:"+in, "--output", "json", "--file", out); err != nil {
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
		if !ok || v.VulnerabilityID == notPostgres {
			continue
		}
		v.FixedVersion = nextFix(v.InstalledVersion, v.FixedVersion)
		if s := nameSeries.FindStringSubmatch(v.PkgName); s != nil && v.FixedVersion != "" && !strings.HasPrefix(v.FixedVersion, s[1]+".") {
			v.FixedVersion, v.Status = "", "fixed in "+v.FixedVersion+", not in the series "+s[1] // See noSource.
		}
		v.PkgID, v.PkgPath, v.InstalledVersion, v.Layer, v.vendor = cmp.Or(at.pkg.ID, at.pkg.Name+"@"+at.pkg.Version), "", at.pkg.fullVersion(), at.pkg.Layer, true
		rep.Results[at.result].Vulns = append(rep.Results[at.result].Vulns, v)
	}
	return nil
}

// nextFix selects the lowest fixed version that is higher than the installed one: each release series has its own.
func nextFix(installed, fixed string) string {
	best := ""
	for _, v := range strings.Split(fixed, ", ") {
		if compareDeb(v, installed) > 0 && (best == "" || compareDeb(v, best) < 0) {
			best = v
		}
	}
	return best
}

// notChecked returns the packages for which no scanner has data.
func notChecked(rep *Report, vendors bool) (out []string) {
	for _, res := range rep.Results {
		if res.Class != "os-pkgs" {
			continue
		}
		dhi := slices.ContainsFunc(res.Packages, func(p rPackage) bool { return dhiRebuilt.MatchString(p.fullVersion()) })
		checked := map[string]bool{} // For example, the modules of nginx with the same version are parts of nginx.
		for _, p := range res.Packages {
			if vendors && vendorProducts(p) != nil {
				checked[p.fullVersion()] = true
			}
		}
		for _, p := range res.Packages {
			known := vendorProducts(p) != nil
			foreign := known || p.Repository.Class == "third-party" || dataMissing(p) || dhi && dhiOwn.MatchString(p.fullVersion())
			if !foreign || checked[p.fullVersion()] {
				continue
			}
			if s := cmp.Or(p.SrcName, p.Name) + " " + p.fullVersion(); !slices.Contains(out, s) {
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

func (a *App) runTool(ctx context.Context, tmp, name string, args ...string) error {
	return a.run(ctx, name, args, append(os.Environ(),
		"TMPDIR="+tmp, "DOCKER_HOST="+a.cfg.DockerHost, "DOCKER_CONFIG="+a.dockerConfigDir(),
		"SYFT_CHECK_FOR_APP_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_CACHE_DIR="+filepath.Join(a.cfg.DataDir, "grype")))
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

// syftVersion returns an empty string if Syft does not answer.
func syftVersion(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "syft", "version", "--output", "json")
	cmd.Env = append(os.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
	b, err := cmd.Output()
	var v struct{ Version string }
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil {
		log.Printf("version of Syft: %v", err)
	}
	return v.Version
}
