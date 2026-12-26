package server

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/agent"
)

// ubuntuSupport tells which vulnerability data a scan uses.
type ubuntuSupport int

const (
	ubuntuUsual ubuntuSupport = iota
	ubuntuPro
	ubuntuEnded // The host does not have Ubuntu Pro, but only the data for Pro has the vulnerabilities.
)

var ubuntuLTS = regexp.MustCompile(`(?m)^VERSION_ID="?(\d\d)\.04"?$`)

// useUbuntuPro tells Trivy to use the data of Ubuntu Pro. Five years after an LTS release, all other data ends, and
// Trivy finds nothing on such a host. The empty result looks safe. A host without Pro also has these vulnerabilities,
// and the check of the package sources then shows that it cannot get the fixes.
func useUbuntuPro(root string, rep agent.Report, now time.Time) (ubuntuSupport, error) {
	release := string(rep.Files["etc/os-release"])
	m := ubuntuLTS.FindStringSubmatch(release)
	if m == nil || !slices.Contains(strings.Split(release, "\n"), "ID=ubuntu") {
		return ubuntuUsual, nil
	}
	year, _ := strconv.Atoi(m[1])
	if year%2 == 1 || now.Before(time.Date(2000+year+5, time.June, 1, 0, 0, 0, 0, time.UTC)) {
		return ubuntuUsual, nil
	}
	// Trivy reads only these fields. The real file also has data of the account, so the agent does not send it.
	p := filepath.Join(root, "var/lib/ubuntu-advantage/status.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return ubuntuUsual, err
	}
	if err := os.WriteFile(p, []byte(`{"attached":true,"services":[{"name":"esm-infra","status":"enabled"}]}`), 0o600); err != nil {
		return ubuntuUsual, err
	}
	if rep.Updates != nil && slices.ContainsFunc(rep.Updates.Sources, func(s agent.Repository) bool { return strings.HasPrefix(s.Label, "UbuntuESM") }) {
		return ubuntuPro, nil
	}
	return ubuntuEnded, nil
}
