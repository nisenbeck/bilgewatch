package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

var (
	URLFormat = regexp.MustCompile(`^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._/-]*)?$`)
)

// contents returns all images and directories that need a list from the agent.
func (r *Report) Contents() []docker.Image {
	out := slices.Clone(r.Dirs)
	if r.Inventory != nil {
		out = append(out, r.Inventory.Images...)
	}
	return out
}

// Report is one file in the folder between the ingest and Bilgewatch.
type Report struct {
	Code     string            `json:"code,omitempty"`
	Token    string            `json:"token"`
	IP       string            `json:"ip"`
	Hostname string            `json:"hostname"`
	Kernel   string            `json:"kernel"`
	Version  string            `json:"version"`
	Files    map[string][]byte `json:"files,omitempty"`

	Programs []Program `json:"programs,omitempty"` // Programs in /usr/local and /opt that no package has

	Updates *UpdateList `json:"updates,omitempty"` // Empty if the system has no package lists of apt.

	System *Integrity `json:"system,omitempty"` // Files that are different from their package
	Signs  []Sign     `json:"signs,omitzero"`   // Empty: nothing found. Missing: not examined.

	Services []Service `json:"services,omitzero"` // Services that wait for connections. Missing: not examined.

	Hardening *Hardening `json:"hardening,omitempty"` // Settings that make an attack easier. Missing: not examined.

	Restarts *Restarts `json:"restarts,omitempty"` // Services that need a restart after an update. Missing: not examined.

	Docker      bool              `json:"docker"`
	DockerError string            `json:"docker_error,omitempty"`
	Inventory   *docker.Inventory `json:"inventory,omitempty"` // Empty if there is no Docker, or if it does not answer.
	Failed      map[string]string `json:"failed,omitempty"`    // The images without a list, with the error.
	Dirs        []docker.Image    `json:"dirs,omitempty"`      // Directories. The image ID is a hash of the contents.
}

// ImageReport has the contents of one image.
type ImageReport struct {
	Token    string          `json:"token"`
	ImageID  string          `json:"image_id"`
	List     json.RawMessage `json:"list"`               // CycloneDX from Trivy
	Programs json.RawMessage `json:"programs,omitempty"` // Programs without a package, from Syft
	Meta     scan.Metadata   `json:"meta"`
	Checks   []scan.Result   `json:"checks"` // Secrets and wrong settings. They have no secret values.
}

// The next functions stop before Go makes objects from the text: "{}," has 3 bytes, but the object for a
// container has more than 300. Without this limit, a small upload could use all memory.
func (r *Report) UnmarshalJSON(b []byte) error {
	if ManyValues(b, MaxValues) {
		return errors.New("too many values")
	}
	type plain Report
	return json.Unmarshal(b, (*plain)(r))
}

func (r *ImageReport) UnmarshalJSON(b []byte) error {
	type plain ImageReport
	x := struct {
		*plain
		Meta   json.RawMessage `json:"meta"`
		Checks json.RawMessage `json:"checks"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	if ManyValues(x.Meta, 50000) || ManyValues(x.Checks, 100000) {
		return errors.New("too many values")
	}
	if x.Checks != nil {
		if err := json.Unmarshal(x.Checks, &r.Checks); err != nil {
			return err
		}
	}
	if x.Meta == nil {
		return nil
	}
	return json.Unmarshal(x.Meta, &r.Meta)
}

// ManyValues counts the values in a valid JSON text.
func ManyValues(b []byte, limit int) bool {
	n, text := 0, false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case text && c == '\\':
			i++
		case c == '"':
			text = !text
		case !text && (c == ',' || c == '{' || c == '['):
			if n++; n > limit {
				return true
			}
		}
	}
	return false
}

// Files are the only files that a report can have, with their maximum size.
var Files = map[string]int64{"etc/os-release": 64 << 10, "etc/debian_version": 1 << 10, DpkgStatus: 32 << 20}

const DpkgStatus = "var/lib/dpkg/status"

const (
	MaxValues = 400000
)

const (
	MaxTargets = 2000 // Images, and also containers.
	maxDirs    = 400  // Directories of the user, and the places with programs without a package
)

var (
	SecretFormat = regexp.MustCompile(`^[0-9A-Za-z]{26,64}$`)
)

var (
	notPlain = regexp.MustCompile(`[^A-Za-z0-9._+~-]+`)
)

var (
	ImageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

var (
	secretRule = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,79}$`)
)

var (
	settingRule = regexp.MustCompile(`^(AVD-)?[A-Z]{2,6}-\d{3,5}$`)
)

var (
	// Only Bilgewatch makes these rules. If a host could send one with a harmless title, an exception for it would hide attacks.
	ownRule = regexp.MustCompile(`^(AVD-)?(IOC|CTR|HST|MAL|CVE)-`)
)

// check refuses data that an agent never sends. Bilgewatch calls it again and does not trust the ingest.
// check examines the report. local is a report about this server: there, the files of the system are optional.
func (r *Report) Check(local bool) error {
	r.Hostname, r.Kernel, r.Version = plain(r.Hostname), plain(r.Kernel), plain(r.Version)
	r.DockerError = common.CutText(r.DockerError, 300)
	if err := checkFiles(r.Files); err != nil && !(local && len(r.Files) == 0) {
		return err
	}
	r.Updates.check()
	if err := checkPrograms(r.Programs); err != nil {
		return err
	}
	if err := errors.Join(r.System.Check(), CheckSigns(r.Signs), checkServices(r.Services), r.Hardening.check(), r.Restarts.check()); err != nil {
		return err
	}
	if len(r.Failed) > MaxTargets {
		return errors.New("too many images")
	}
	for id, msg := range r.Failed {
		if !ImageID.MatchString(id) || len(msg) > 500 {
			return errors.New("an image is not valid")
		}
	}
	if len(r.Dirs) > maxDirs {
		return errors.New("too many directories")
	}
	dirs := map[string]bool{}
	for _, d := range r.Dirs {
		if !common.GoodDir(d.Name) || !ImageID.MatchString(d.ImageID) || dirs[d.Name] {
			return fmt.Errorf("the directory %.80q is not valid", d.Name)
		}
		dirs[d.Name] = true
	}
	if r.Inventory == nil {
		return nil
	}
	const maxSize = 1 << 40
	if r.Inventory.Dangling < 0 || r.Inventory.Dangling > 1e6 || r.Inventory.DanglingSize < 0 || r.Inventory.DanglingSize > maxSize {
		return errors.New("a size is not valid")
	}
	if err := r.Inventory.Volumes.Check(); err != nil {
		return err
	}
	if !r.Docker || len(r.Inventory.Images) > MaxTargets || len(r.Inventory.Containers) > MaxTargets {
		return errors.New("too many images or containers")
	}
	// Some names become part of commands that a user copies.
	name := func(s string, empty bool) bool { return empty && s == "" || docker.ValidName.MatchString(s) }
	text := func(s string) bool { return len(s) <= 1000 && !common.ControlChar.MatchString(s) }
	seen, users := map[string]bool{}, 0
	for _, im := range r.Inventory.Images {
		if !name(im.Name, false) || !ImageID.MatchString(im.ImageID) || seen[im.Name] || im.Size < 0 || im.Size > maxSize {
			return fmt.Errorf("the image %.80q is not valid", im.Name)
		}
		seen[im.Name] = true
		if users += len(im.Containers); users > MaxTargets {
			return errors.New("too many images or containers")
		}
		for _, c := range im.Containers {
			if !name(c.Name, false) || !text(c.State) {
				return fmt.Errorf("a container of the image %.80q is not valid", im.Name)
			}
		}
	}
	seen = map[string]bool{}
	for _, c := range r.Inventory.Containers {
		if !name(c.Name, false) || !name(c.ImageName, true) || !name(c.Wanted, true) || !text(c.Project) || !text(c.Service) || !text(c.Workdir) || !text(c.Hash) || seen[c.Name] {
			return fmt.Errorf("the container %.80q is not valid", c.Name)
		}
		seen[c.Name] = true
		if err := c.Programs.Check(); err != nil {
			return err
		}
		if b, err := json.Marshal(c.Inspect); err != nil || len(b) > 256<<10 {
			return fmt.Errorf("the settings of the container %.80q are too large", c.Name)
		}
		for port := range c.Inspect.HostConfig.PortBindings {
			if !docker.Port.MatchString(port) {
				return fmt.Errorf("a port of the container %.80q is not valid", c.Name)
			}
		}
	}
	return nil
}

func (r *ImageReport) Check() error {
	if !ImageID.MatchString(r.ImageID) || len(r.List) == 0 {
		return errors.New("the image is not valid")
	}
	// Trivy and Bilgewatch make large objects from small values. The largest real image has 52000 values.
	if ManyValues(r.List, 600000) || ManyValues(r.Programs, 50000) {
		return errors.New("too many values")
	}
	if len(r.Meta.DiffIDs) > 300 || len(r.Meta.Layers) > 300 || len(r.Meta.ImageConfig.History) > 2000 {
		return errors.New("the image has too many layers")
	}
	for _, d := range r.Meta.DiffIDs {
		if !ImageID.MatchString(d) {
			return errors.New("a layer is not valid")
		}
	}
	n := 0
	for i := range r.Checks {
		c := &r.Checks[i]
		if n += len(c.Secrets) + len(c.Misconfs); n > 5000 || len(c.Packages) > 0 || len(c.Vulns) > 0 {
			return errors.New("the results for secrets and settings are not valid")
		}
		c.Target, c.Class, c.Type = common.CutText(common.ControlChar.ReplaceAllString(c.Target, "?"), 500), common.CutText(c.Class, 50), common.CutText(c.Type, 50)
		for j := range c.Secrets {
			s := &c.Secrets[j]
			if !secretRule.MatchString(s.RuleID) || s.Layer.DiffID != "" && !ImageID.MatchString(s.Layer.DiffID) {
				return fmt.Errorf("the rule %.80q is not valid", s.RuleID)
			}
			s.Match, s.Title, s.Category = "", common.CutText(s.Title, 200), common.CutText(s.Category, 100)
		}
		for j := range c.Misconfs {
			m := &c.Misconfs[j]
			if !settingRule.MatchString(m.ID) || ownRule.MatchString(m.ID) {
				return fmt.Errorf("the rule %.80q is not valid", m.ID)
			}
			m.Title, m.Description, m.Message, m.Resolution = common.CutText(m.Title, 300), common.CutText(m.Description, 3000), common.CutText(m.Message, 1000), common.CutText(m.Resolution, 1000)
			if m.References = nil; !strings.HasPrefix(m.PrimaryURL, "https://avd.aquasec.com/") {
				m.PrimaryURL = ""
			}
		}
	}
	for _, l := range r.Meta.Layers {
		if l.Size < 0 || l.Size > 1<<40 {
			return errors.New("a layer is not valid")
		}
	}
	return nil
}

func checkFiles(files map[string][]byte) error {
	for n, b := range files {
		if limit, ok := Files[n]; !ok || int64(len(b)) > limit {
			return fmt.Errorf("the file %.60q is not permitted", n)
		}
	}
	if len(files["etc/os-release"]) == 0 {
		return errors.New("a file is missing")
	}
	return nil
}

// HasPackages is false for a system without dpkg. Bilgewatch then examines only its images and containers.
func (r *Report) HasPackages() bool { return len(r.Files[DpkgStatus]) > 0 }

func plain(s string) string {
	s = notPlain.ReplaceAllString(s, "-")
	return s[:min(len(s), 64)]
}

// empty tells that the scanners know nothing in this folder. A target without contents would look safe.
func (r ImageReport) empty() bool {
	var list struct{ Components []json.RawMessage }
	var programs struct{ Artifacts []json.RawMessage }
	return json.Unmarshal(r.List, &list) == nil && json.Unmarshal(r.Programs, &programs) == nil && len(list.Components)+len(programs.Artifacts) == 0
}
