package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// The ingest is a separate container with its own port. Other computers can reach it, but not the web interface.
// It has no database, no Docker and no logins. It examines each package list and puts it into
// a folder. Bilgewatch reads the folder and does not trust it. In the other direction, Bilgewatch writes
// one file with the hashes of the tokens, and the ingest can only read this file.

type authFile struct {
	Codes []authCode `json:"codes"`
	Hosts []authHost `json:"hosts"`
}
type authCode struct {
	Hash  string `json:"hash"`
	Until int64  `json:"until"`
}
type authHost struct {
	ID    int64  `json:"id"`
	Token string `json:"token"`
	IP    string `json:"ip"` // Empty: each address is permitted.
}

// agentReport is one file in the folder between the ingest and Bilgewatch.
type agentReport struct {
	Code     string            `json:"code,omitempty"`
	Token    string            `json:"token"`
	IP       string            `json:"ip"`
	Hostname string            `json:"hostname"`
	Kernel   string            `json:"kernel"`
	Version  string            `json:"version"`
	Files    map[string][]byte `json:"files,omitempty"`

	Programs []program `json:"programs,omitempty"` // Programs in /usr/local and /opt that no package has

	Updates *updateList `json:"updates,omitempty"` // Empty if the system has no package lists of apt.

	System *integrity `json:"system,omitempty"` // Files that are different from their package
	Signs  []sign     `json:"signs,omitzero"`   // Empty: nothing found. Missing: not examined.

	Docker      bool              `json:"docker"`
	DockerError string            `json:"docker_error,omitempty"`
	Inventory   *inventory        `json:"inventory,omitempty"` // Empty if there is no Docker, or if it does not answer.
	Failed      map[string]string `json:"failed,omitempty"`    // The images without a list, with the error.
	Dirs        []imageTarget     `json:"dirs,omitempty"`      // Directories. The image ID is a hash of the contents.
}

// imageReport has the contents of one image.
type imageReport struct {
	Token    string          `json:"token"`
	ImageID  string          `json:"image_id"`
	List     json.RawMessage `json:"list"`               // CycloneDX from Trivy
	Programs json.RawMessage `json:"programs,omitempty"` // Programs without a package, from Syft
	Meta     rMetadata       `json:"meta"`
	Checks   []rResult       `json:"checks"` // Secrets and wrong settings. They have no secret values.
}

// The next functions stop before Go makes objects from the text: "{}," has 3 bytes, but the object for a
// container has more than 300. Without this limit, a small upload could use all memory.
func (r *agentReport) UnmarshalJSON(b []byte) error {
	if manyValues(b, maxValues) {
		return errors.New("too many values")
	}
	type plain agentReport
	return json.Unmarshal(b, (*plain)(r))
}

func (r *imageReport) UnmarshalJSON(b []byte) error {
	type plain imageReport
	x := struct {
		*plain
		Meta   json.RawMessage `json:"meta"`
		Checks json.RawMessage `json:"checks"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	if manyValues(x.Meta, 50000) || manyValues(x.Checks, 100000) {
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

// manyValues counts the values in a valid JSON text.
func manyValues(b []byte, limit int) bool {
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

// agentFiles are the only files that a report can have, with their maximum size.
var agentFiles = map[string]int64{"etc/os-release": 64 << 10, "etc/debian_version": 1 << 10, dpkgStatus: 32 << 20}

const dpkgStatus = "var/lib/dpkg/status"

const (
	maxUpload      = 16 << 20 // Compressed
	maxReport      = 64 << 20
	maxValues      = 400000
	maxTargets     = 2000 // Images, and also containers.
	reportInterval = 5 * time.Minute
)

var (
	agentSecret = regexp.MustCompile(`^[0-9A-Za-z]{26,64}$`)
	agentToken  = regexp.MustCompile(`^Bearer ([0-9a-f]{64})$`)
	notPlain    = regexp.MustCompile(`[^A-Za-z0-9._+~-]+`)
	imageID     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	dockerName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,300}$`)
	secretRule  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,79}$`)
	settingRule = regexp.MustCompile(`^(AVD-)?[A-Z]{2,6}-\d{3,5}$`)
	// Only Bilgewatch makes these rules. If a host could send one with a harmless title, an exception for it would hide attacks.
	ownRule    = regexp.MustCompile(`^(AVD-)?(IOC|CTR|MAL|CVE)-`)
	dockerPort = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?/(tcp|udp|sctp)$`)
	// Also characters that change the direction of a text: a command must look like it is.
	controlChar = regexp.MustCompile(`[\x00-\x1f\x7f-\x{9f}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2066}-\x{2069}]`)
)

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

type ingest struct {
	in, auth string
	programs string
	slots    chan struct{}
	mu       sync.Mutex
	busy     map[string]bool
	last     map[string]time.Time
}

func newIngest(in, auth string) *ingest {
	return &ingest{in: in, auth: auth, programs: "/usr/local/bin", slots: make(chan struct{}, 2), busy: map[string]bool{}, last: map[string]time.Time{}}
}

func runIngest(ctx context.Context, listen, in, auth string) error {
	srv := &http.Server{Addr: listen, Handler: newIngest(in, auth).routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 20 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	go func() { <-ctx.Done(); srv.Close() }()
	parts, _ := filepath.Glob(filepath.Join(in, "*.part")) // From an earlier stop.
	for _, f := range parts {
		os.Remove(f)
	}
	log.Printf("agent ingest listens on %s", listen)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (g *ingest) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	// The agent is this same program. The command for the installation has its checksum.
	m.HandleFunc("GET /agent/bilgewatch-agent", func(w http.ResponseWriter, r *http.Request) { serveProgram(w, r, "/proc/self/exe") })
	m.HandleFunc("GET /agent/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		want := map[string]string{"trivy": trivyHash, "syft": syftHash}[name]
		if want == "" {
			http.NotFound(w, r)
			return
		}
		// These files are large. Only a registered server gets them.
		if _, _, err := g.known(r); err != nil {
			http.Error(w, "not permitted", 401)
			return
		}
		// An old agent would refuse the file after the download.
		if r.URL.Query().Get("sha256") != want {
			http.Error(w, "this Bilgewatch has a different version. Update the agent", 409)
			return
		}
		serveProgram(w, r, filepath.Join(g.programs, name))
	})
	answer := func(f func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			err := f(w, r)
			var he httpError
			switch {
			case err == nil:
				io.WriteString(w, "ok\n")
				return
			case !errors.As(err, &he):
				log.Printf("%s from %s: %v", r.URL.Path, clientIP(r), err)
				he = httpError{500, "internal error"}
			case he.code != 401: // Each scanner on the internet causes 401.
				log.Printf("%s from %s: %q", r.URL.Path, clientIP(r), he.msg)
			}
			w.Header().Set("Connection", "close") // Do not read the rest of the request.
			http.Error(w, he.msg, he.code)
		}
	}
	m.HandleFunc("POST /v1/enroll", answer(g.enroll))
	m.HandleFunc("POST /v1/report", answer(g.report))
	m.HandleFunc("POST /v1/image", answer(g.image))
	return m
}

func (g *ingest) readAuth() (f authFile, err error) {
	b, err := os.ReadFile(filepath.Join(g.auth, "auth.json"))
	if errors.Is(err, os.ErrNotExist) {
		return f, nil // Bilgewatch did not start yet.
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	return f, err
}

func (g *ingest) enroll(w http.ResponseWriter, r *http.Request) error {
	auth, err := g.readAuth()
	if err != nil {
		return err
	}
	if clientIP(r) == "" {
		return errNoAddress
	}
	code, token := r.Header.Get("X-Enroll-Code"), agentToken.FindStringSubmatch(r.Header.Get("Authorization"))
	if token == nil || !agentSecret.MatchString(code) {
		return httpError{401, "not permitted"}
	}
	// The comparison uses hashes, so its duration tells nothing about the code.
	hash := hashOf(code)
	for _, c := range auth.Codes {
		if c.Hash != hash || c.Until < now() {
			continue
		}
		name := "enroll-" + hash + ".json"
		if _, err := os.Lstat(filepath.Join(g.in, name)); err == nil {
			return httpError{409, "this code is already in use"}
		}
		return g.accept(w, r, name, name, func(b []byte) (any, error) {
			rep := agentReport{}
			if err := json.Unmarshal(b, &rep); err != nil {
				return nil, err
			}
			rep.Code, rep.Token, rep.IP = hash, hashOf(token[1]), clientIP(r)
			return rep, rep.check(false)
		})
	}
	return httpError{401, "the code is not valid or too old"}
}

// known finds the host that has the token. If the address is not permitted, the host is known but there is an error.
func (g *ingest) known(r *http.Request) (h authHost, hash string, err error) {
	auth, err := g.readAuth()
	if err != nil {
		return h, "", err
	}
	token := agentToken.FindStringSubmatch(r.Header.Get("Authorization"))
	if token == nil {
		return h, "", httpError{401, "not permitted"}
	}
	if clientIP(r) == "" {
		return h, "", errNoAddress
	}
	hash = hashOf(token[1])
	i := slices.IndexFunc(auth.Hosts, func(h authHost) bool { return h.Token == hash })
	if i < 0 {
		return h, "", httpError{401, "this host is not registered"}
	}
	h = auth.Hosts[i]
	if ip := clientIP(r); h.IP != "" && !sameAddress(h.IP, ip) {
		if err := g.write(fmt.Sprintf("refused-%d.json", h.ID), agentReport{Token: hash, IP: ip}); err != nil {
			return h, "", err
		}
		return h, "", httpError{403, "this host has a new address. Permit the address in Bilgewatch"}
	}
	return h, hash, nil
}

var errNoAddress = httpError{400, "nginx must send the address of the client in the header X-Real-IP"}

func (g *ingest) report(w http.ResponseWriter, r *http.Request) error {
	h, hash, err := g.known(r)
	if err != nil {
		return err
	}
	return g.accept(w, r, fmt.Sprintf("report-%d.json", h.ID), h.Token, func(b []byte) (any, error) {
		rep := agentReport{}
		if err := json.Unmarshal(b, &rep); err != nil {
			return nil, err
		}
		rep.Code, rep.Token, rep.IP = "", hash, clientIP(r)
		return rep, rep.check(false)
	})
}

func (g *ingest) image(w http.ResponseWriter, r *http.Request) error {
	h, hash, err := g.known(r)
	if err != nil {
		return err
	}
	// Bilgewatch empties the folder each 3 seconds. A host must not fill it before that.
	if waiting, _ := filepath.Glob(filepath.Join(g.in, fmt.Sprintf("image-%d-*.json", h.ID))); len(waiting) >= 20 {
		return httpError{503, "Bilgewatch did not read the last images yet, try again"}
	}
	// Each upload gets its own name.
	return g.accept(w, r, fmt.Sprintf("image-%d-%s.json", h.ID, rand.Text()), h.Token, func(b []byte) (any, error) {
		rep := imageReport{}
		if err := json.Unmarshal(b, &rep); err != nil {
			return nil, err
		}
		rep.Token = hash
		return rep, rep.check()
	})
}

func serveProgram(w http.ResponseWriter, r *http.Request, path string) {
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", time.Time{}, f)
}

// accept reads a report, examines it and writes it to the folder. Only one upload for each sender runs at a time.
func (g *ingest) accept(w http.ResponseWriter, r *http.Request, name, sender string, parse func([]byte) (any, error)) error {
	g.mu.Lock()
	for n, t := range g.last {
		if time.Since(t) > reportInterval {
			delete(g.last, n)
		}
	}
	if g.busy[sender] {
		g.mu.Unlock()
		return httpError{429, "an upload of this host already runs"}
	}
	if _, soon := g.last[name]; soon {
		g.mu.Unlock()
		return httpError{429, "wait 5 minutes before the next report"}
	}
	g.busy[sender] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.busy, sender); g.mu.Unlock() }()
	if free, ok := freeSpace(g.in); ok && free < minFree {
		return httpError{503, "the disk of the Bilgewatch server is almost full"}
	}
	// First read all from the network. A slow connection must not hold a place in the queue.
	packed, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUpload))
	if err != nil {
		return httpError{400, "the upload is too large or not complete"}
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	case <-time.After(time.Minute):
		return httpError{503, "other hosts send their reports now, try again"}
	}
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return httpError{400, "the report is not valid"}
	}
	b, err := io.ReadAll(io.LimitReader(z, maxReport+1))
	if err != nil || len(b) > maxReport {
		return httpError{400, "the report is damaged or too large"}
	}
	rep, err := parse(b)
	if err != nil {
		return httpError{400, "the report is not valid: " + cutText(err.Error(), 200)}
	}
	if err := g.write(name, rep); err != nil {
		return err
	}
	if !strings.HasPrefix(name, "image-") { // An image has a new name each time.
		g.mu.Lock()
		g.last[name] = time.Now()
		g.mu.Unlock()
	}
	return nil
}

func (g *ingest) write(name string, rep any) error {
	return writePrivate(filepath.Join(g.in, name), rep)
}

// check refuses data that an agent never sends. Bilgewatch calls it again and does not trust the ingest.
// check examines the report. local is a report about this server: there, the files of the system are optional.
func (r *agentReport) check(local bool) error {
	r.Hostname, r.Kernel, r.Version = plain(r.Hostname), plain(r.Kernel), plain(r.Version)
	r.DockerError = cutText(r.DockerError, 300)
	if err := checkFiles(r.Files); err != nil && !(local && len(r.Files) == 0) {
		return err
	}
	r.Updates.check()
	if err := checkPrograms(r.Programs); err != nil {
		return err
	}
	if err := errors.Join(r.System.check(), checkSigns(r.Signs)); err != nil {
		return err
	}
	if len(r.Failed) > maxTargets {
		return errors.New("too many images")
	}
	for id, msg := range r.Failed {
		if !imageID.MatchString(id) || len(msg) > 500 {
			return errors.New("an image is not valid")
		}
	}
	if len(r.Dirs) > 200 {
		return errors.New("too many directories")
	}
	dirs := map[string]bool{}
	for _, d := range r.Dirs {
		if !goodDir(d.Name) || !imageID.MatchString(d.ImageID) || dirs[d.Name] {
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
	if err := r.Inventory.Volumes.check(); err != nil {
		return err
	}
	if !r.Docker || len(r.Inventory.Images) > maxTargets || len(r.Inventory.Containers) > maxTargets {
		return errors.New("too many images or containers")
	}
	// Some names become part of commands that a user copies.
	name := func(s string, empty bool) bool { return empty && s == "" || dockerName.MatchString(s) }
	text := func(s string) bool { return len(s) <= 1000 && !controlChar.MatchString(s) }
	seen, users := map[string]bool{}, 0
	for _, im := range r.Inventory.Images {
		if !name(im.Name, false) || !imageID.MatchString(im.ImageID) || seen[im.Name] || im.Size < 0 || im.Size > maxSize {
			return fmt.Errorf("the image %.80q is not valid", im.Name)
		}
		seen[im.Name] = true
		if users += len(im.Containers); users > maxTargets {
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
		if err := c.Programs.check(); err != nil {
			return err
		}
		if b, err := json.Marshal(c.Inspect); err != nil || len(b) > 256<<10 {
			return fmt.Errorf("the settings of the container %.80q are too large", c.Name)
		}
		for port := range c.Inspect.HostConfig.PortBindings {
			if !dockerPort.MatchString(port) {
				return fmt.Errorf("a port of the container %.80q is not valid", c.Name)
			}
		}
	}
	return nil
}

func (r *imageReport) check() error {
	if !imageID.MatchString(r.ImageID) || len(r.List) == 0 {
		return errors.New("the image is not valid")
	}
	// Trivy and Bilgewatch make large objects from small values. The largest real image has 52000 values.
	if manyValues(r.List, 600000) || manyValues(r.Programs, 50000) {
		return errors.New("too many values")
	}
	if len(r.Meta.DiffIDs) > 300 || len(r.Meta.Layers) > 300 || len(r.Meta.ImageConfig.History) > 2000 {
		return errors.New("the image has too many layers")
	}
	for _, d := range r.Meta.DiffIDs {
		if !imageID.MatchString(d) {
			return errors.New("a layer is not valid")
		}
	}
	n := 0
	for i := range r.Checks {
		c := &r.Checks[i]
		if n += len(c.Secrets) + len(c.Misconfs); n > 5000 || len(c.Packages) > 0 || len(c.Vulns) > 0 {
			return errors.New("the results for secrets and settings are not valid")
		}
		c.Target, c.Class, c.Type = cutText(controlChar.ReplaceAllString(c.Target, "?"), 500), cutText(c.Class, 50), cutText(c.Type, 50)
		for j := range c.Secrets {
			s := &c.Secrets[j]
			if !secretRule.MatchString(s.RuleID) || s.Layer.DiffID != "" && !imageID.MatchString(s.Layer.DiffID) {
				return fmt.Errorf("the rule %.80q is not valid", s.RuleID)
			}
			s.Match, s.Title, s.Category = "", cutText(s.Title, 200), cutText(s.Category, 100)
		}
		for j := range c.Misconfs {
			m := &c.Misconfs[j]
			if !settingRule.MatchString(m.ID) || ownRule.MatchString(m.ID) {
				return fmt.Errorf("the rule %.80q is not valid", m.ID)
			}
			m.Title, m.Description, m.Message, m.Resolution = cutText(m.Title, 300), cutText(m.Description, 3000), cutText(m.Message, 1000), cutText(m.Resolution, 1000)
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
		if limit, ok := agentFiles[n]; !ok || int64(len(b)) > limit {
			return fmt.Errorf("the file %.60q is not permitted", n)
		}
	}
	if len(files["etc/os-release"]) == 0 {
		return errors.New("a file is missing")
	}
	return nil
}

// hasPackages is false for a system without dpkg. Bilgewatch then examines only its images and containers.
func (r *agentReport) hasPackages() bool { return len(r.Files[dpkgStatus]) > 0 }

func plain(s string) string {
	s = notPlain.ReplaceAllString(s, "-")
	return s[:min(len(s), 64)]
}

// clientIP uses the header of nginx. Only nginx can reach the port, and local programs on the server.
// Without the header, all hosts would have the address of Docker, and the check of the address would do nothing.
func clientIP(r *http.Request) string {
	return clientAddress(strings.TrimSpace(r.Header.Get("X-Real-IP")))
}

func clientAddress(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// sameAddress compares only the network part of an IPv6 address, because a computer can change the rest.
func sameAddress(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil || x.Is4() != y.Is4() {
		return false
	}
	if x.Is4() {
		return x == y
	}
	p, _ := x.Prefix(64)
	return p.Contains(y)
}
