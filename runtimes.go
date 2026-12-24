package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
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
		Version string
		Metrics struct{ BaseScore float64 }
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
		id, desc, score := v.ID, v.Description, 0.0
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
				}
			}
		}
		o := rVuln{VulnerabilityID: id, PkgID: m.Artifact.Name + "@" + m.Artifact.Version, PkgName: runtimeName(m.Artifact.Name), PkgPath: m.Artifact.path(),
			InstalledVersion: m.Artifact.Version, FixedVersion: strings.Join(v.Fix.Versions, ", "), Status: v.Fix.State,
			Severity: strings.ToUpper(v.Severity), Title: firstSentence(desc), Description: desc, PrimaryURL: v.DataSource, References: refs, Layer: m.Artifact.layer(),
			CVSS: map[string]struct{ V2Score, V3Score, V40Score float64 }{"nvd": {V3Score: score}}}
		if o.Severity == "NEGLIGIBLE" {
			o.Severity = "LOW"
		}
		out = append(out, o)
	}
	return out, nil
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
func source(class, eco string) string {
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
