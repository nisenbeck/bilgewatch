package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// This file shows which programs and data of other makers are in Bilgewatch, with their licenses and their age.

type otherTool struct{ name, repo, purpose, license string }

var otherTools = []otherTool{
	{"trivy", "aquasecurity/trivy", "Finds packages, vulnerabilities, secrets and wrong settings", "Apache-2.0"},
	{"syft", "anchore/syft", "Finds programs without a package, and makes the lists of the contents", "Apache-2.0"},
	{"grype", "anchore/grype", "Finds vulnerabilities in the programs that Syft found", "Apache-2.0"},
}

type otherData struct{ name, purpose, license, url, feed string }

var otherSources = []otherData{
	{"Trivy database", "Vulnerabilities of packages. Trivy loads it", "Apache-2.0", "https://github.com/aquasecurity/trivy-db", "trivy"},
	{"Grype database", "Vulnerabilities of programs. Grype loads it", "Apache-2.0", "https://github.com/anchore/grype-db", "grype"},
	{"CISA KEV", "CVEs with known attacks", "CC0-1.0", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "threats"},
	{"EPSS", "Probability of an attack in the next 30 days, from Empirical Security and FIRST", "Free to use, attribution requested", "https://www.first.org/epss/", "threats"},
	{"endoflife.date", "End of support of operating systems and programs", "MIT", "https://endoflife.date", "lifecycles"},
	{"OpenSSF Malicious Packages", "Packages with malicious code", "Apache-2.0", "https://github.com/ossf/malicious-packages", "malware"},
}

// toolVersion returns an empty string if the program does not answer.
func toolVersion(ctx context.Context, name string) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	format := "--output"
	if name == "trivy" {
		format = "--format"
	}
	cmd := exec.CommandContext(ctx, name, "version", format, "json")
	cmd.Env = append(os.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false")
	b, err := cmd.Output()
	var v struct{ Version string }
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil {
		log.Printf("version of %s: %v", name, err)
	}
	return strings.TrimPrefix(v.Version, "v")
}

// noteTools keeps the versions, because a new process for each view of the page is slow.
func (a *App) noteTools(ctx context.Context) {
	for _, t := range otherTools {
		if v := toolVersion(ctx, t.name); v != "" && v != a.setting("tool_"+t.name) {
			a.setSetting("tool_"+t.name, v)
		}
	}
}

type release struct {
	Version string `json:"tag_name"`
	Date    string `json:"published_at"`
}

const releasesURL = "https://api.github.com/repos/"

// updateReleases asks GitHub for the newest versions. This is only for information, so a failure is not a problem to show.
func (a *App) updateReleases(ctx context.Context, base string) error {
	for _, t := range otherTools {
		var r release
		err := fetchLarge(ctx, base+t.repo+"/releases/latest", 5<<20, 30*time.Second, func(b io.Reader) error { return json.NewDecoder(b).Decode(&r) })
		if err == nil && r.Version == "" {
			err = errors.New("the answer has no version")
		}
		if err != nil {
			log.Printf("newest version of %s: %v", t.name, err)
			continue
		}
		r.Version = strings.TrimPrefix(r.Version, "v")
		b, _ := json.Marshal(r)
		if err := a.setSetting("latest_"+t.name, string(b)); err != nil {
			return err
		}
	}
	return nil
}

// trivyData returns the date of the Trivy database, or 0.
func (a *App) trivyData() int64 {
	var meta struct{ UpdatedAt time.Time }
	if b, err := os.ReadFile(filepath.Join(a.cfg.DataDir, "cache/db/metadata.json")); err != nil || json.Unmarshal(b, &meta) != nil {
		return 0
	}
	return meta.UpdatedAt.Unix()
}

func (a *App) getTools(http.ResponseWriter, *http.Request) (any, error) {
	tools, sources := []map[string]any{}, []map[string]any{}
	for _, t := range otherTools {
		var latest release
		if s := a.setting("latest_" + t.name); s != "" {
			if err := json.Unmarshal([]byte(s), &latest); err != nil {
				return nil, err
			}
		}
		version := a.setting("tool_" + t.name)
		tools = append(tools, map[string]any{"name": strings.ToUpper(t.name[:1]) + t.name[1:], "purpose": t.purpose, "license": t.license, "url": "https://github.com/" + t.repo,
			"license_url": "https://github.com/" + t.repo + "/blob/main/LICENSE", "version": version, "latest": latest.Version, "latest_date": latest.Date, "newer": version != "" && latest.Version != "" && naturalCompare(latest.Version, version) > 0})
	}
	for _, s := range otherSources {
		var updated int64
		switch s.feed {
		case "trivy":
			updated = a.trivyData()
		case "grype":
			files, _ := filepath.Glob(filepath.Join(a.cfg.DataDir, "grype", "*", "vulnerability.db"))
			for _, f := range files {
				if st, err := os.Stat(f); err == nil {
					updated = max(updated, st.ModTime().Unix())
				}
			}
		default:
			updated, _ = strconv.ParseInt(a.setting("feed_"+s.feed), 10, 64)
		}
		sources = append(sources, map[string]any{"name": s.name, "purpose": s.purpose, "license": s.license, "url": s.url, "updated": updated})
	}
	return map[string]any{"tools": tools, "sources": sources, "feeds": a.cfg.Feeds}, nil
}
