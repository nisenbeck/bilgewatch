package main

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The agent runs on other servers. It is this same program with the name "bilgewatch-agent".
// A timer starts it each hour. It sends the installed packages of the system, and if Docker is there,
// also the images and containers. It opens no port and accepts no commands from Bilgewatch.
//
// The agent has its own user without rights. It never sees the Docker socket: a second service gives it
// only the calls that read (see runSocketProxy). This service starts only if Docker is there.

// The build sets the hashes of the scanners. The agent does not start a different file.
var trivyHash, syftHash string

// agentProtocol changes if servers must get a new agent. A new Trivy or Syft is not a reason: the list
// of packages from an older version is still good.
const agentProtocol = "3"

// agentRevision goes up with each other change of the agent that the servers must get. TestAgentRevision
// tells if somebody forgot it.
const agentRevision = 8

func agentVersion() string {
	return fmt.Sprintf("%s-%s-%s-%d", agentProtocol, trivyHash[:min(8, len(trivyHash))], syftHash[:min(8, len(syftHash))], agentRevision)
}

// agentBehind tells if the agent of a server has an earlier revision. The first agents had no revision.
func agentBehind(version string) bool {
	p := strings.Split(version, "-")
	if p[0] != agentProtocol {
		return false // It is too old, and this has its own message.
	}
	return agentNumber(version) < agentRevision
}

func agentNumber(version string) (n int) {
	if p := strings.Split(version, "-"); len(p) > 3 {
		n, _ = strconv.Atoi(p[3])
	}
	return n
}

const (
	agentUser   = "bilgewatch-agent"
	agentBinary = "/usr/local/sbin/bilgewatch-agent" // In a different folder, SELinux gives the services no access to Docker.
	agentEtc    = "/etc/bilgewatch-agent"
	agentState  = "/var/lib/bilgewatch-agent"
	agentUnit   = "/etc/systemd/system/bilgewatch-agent"
	agentSocket = "/run/bilgewatch-agent/docker.sock"
	dockerSock  = "/var/run/docker.sock"
	resend      = 20 * time.Hour
	remoteBeat  = 5 * time.Hour // An agent sends a report after this time also without a change. See silentHours.
)

var errUnknownHost = errors.New("Bilgewatch refused this server")

type agent struct {
	app   *App // Only for the functions that start Trivy and Syft.
	url   string
	token string
	root  string // "/", other in tests.
	dirs  []string
	// Only for the local agent, see local.go.
	spool, scanDir   string
	again, all, more bool
	docker           string // The socket of Docker, only to see if it is there.
	cl               *http.Client
	state            sentState
	pause            time.Duration
	bin              string
	binErr           error
	programs         []program // See programs.go.
	places           []string
	looked           time.Time
	aptKey           string // The state of the files for aptList.
	aptList          updateList
	aptDate          time.Time // The distribution signed the newest list at this time.
}

type sentState struct {
	Report string              `json:"report"` // The hash of the last report.
	Sent   time.Time           `json:"sent"`
	Images map[string]int64    `json:"images"` // The time of the last upload.
	Failed map[string]failure  `json:"failed"`
	Dirs   map[string]dirState `json:"dirs"`

	Volumes   map[string]int64 `json:"volumes,omitempty"` // The size of each volume
	VolumesAt int64            `json:"volumes_at,omitempty"`

	System     *integrity                  `json:"system,omitempty"`
	SystemAt   int64                       `json:"system_at,omitempty"`
	Signs      []sign                      `json:"signs,omitzero"`
	SignsAt    int64                       `json:"signs_at,omitempty"`
	SignsTry   int64                       `json:"signs_try,omitempty"`
	Containers map[string]checkedContainer `json:"containers,omitempty"`
}

type failure struct {
	Text    string `json:"text"`
	Time    int64  `json:"time"`
	Version string `json:"version"`
}

// again tells if the agent must try this again now. Each try can need much time.
func (f failure) again() bool {
	return time.Since(time.Unix(f.Time, 0)) > resend || f.Version != agentVersion()
}

type dirState struct {
	ID   string `json:"id"` // A hash of the list
	Time int64  `json:"time"`

	Version string `json:"version"`
}

// listError is an error of a scanner. A new try has the same result and can need much time. Other errors,
// for example a full disk, can go away at each moment.
type listError struct{ error }

func failed(err error) failure {
	f := failure{Text: cutText(err.Error(), 500), Version: agentVersion()}
	var slow listError
	var no refused
	if errors.As(err, &slow) || errors.As(err, &no) {
		f.Time = now()
	}
	return f
}

func agentMain(ctx context.Context, args []string) error {
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch {
	case cmd == "show" && len(args) == 0:
		return showAgent(ctx, os.Stdout)
	case cmd == "install" && len(args) == 1:
		if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			fmt.Print("Code from the page Hosts: ")
		}
		code, _ := bufio.NewReader(io.LimitReader(os.Stdin, 200)).ReadString('\n')
		return installAgent(ctx, strings.TrimRight(args[0], "/"), strings.TrimSpace(code))
	case cmd == "update" && len(args) == 0:
		return updateAgent()
	case cmd == "uninstall" && len(args) == 0:
		return uninstallAgent()
	case cmd == "send" && len(args) == 0:
		g, err := newAgent(os.Getenv("BILGEWATCH_URL"), filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "token"), os.Getenv("STATE_DIRECTORY"))
		if err != nil {
			return err
		}
		for _, d := range strings.Split(os.Getenv("BILGEWATCH_DIRS"), ":") {
			if d = strings.TrimSpace(d); d != "" && filepath.IsAbs(d) {
				g.dirs = append(g.dirs, filepath.Clean(d))
			}
		}
		return g.send(ctx)
	case cmd == "docker-proxy" && len(args) == 0:
		return runSocketProxy(ctx, dockerSock, agentSocket, "", 0o660)
	}
	return errors.New("use: bilgewatch-agent show | install <url> | update | uninstall")
}

func agentClient() *http.Client {
	return &http.Client{
		Timeout:       20 * time.Minute,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 5 * time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("a redirect is not permitted") }, // The token must not go to a different server.
	}
}

func newAgent(url, tokenFile, state string) (*agent, error) {
	if !agentURL.MatchString(url) {
		return nil, errors.New("the address must start with https://")
	}
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	if state == "" {
		return nil, errors.New("start the agent with: systemctl start bilgewatch-agent")
	}
	g := &agent{app: &App{cfg: Config{DataDir: state, DockerHost: "unix://" + agentSocket}}, url: url, token: strings.TrimSpace(string(b)), root: "/", docker: dockerSock, cl: agentClient(), pause: 10 * time.Second}
	return g, nil
}

func (g *agent) path(p ...string) string {
	return filepath.Join(append([]string{g.app.cfg.DataDir}, p...)...)
}

func (g *agent) send(ctx context.Context) error {
	os.RemoveAll(g.path("tmp"))
	for _, d := range []string{"tmp", "sbom", "images"} {
		if err := os.MkdirAll(g.path(d), 0o700); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(g.path("state.json"))
	fresh := errors.Is(err, os.ErrNotExist)
	if err == nil {
		err = json.Unmarshal(b, &g.state)
	}
	if err != nil && !fresh {
		log.Printf("the state is not readable, start from zero: %v", err)
	}
	if g.state.Images == nil {
		g.state.Images = map[string]int64{}
	}
	if g.state.Failed == nil {
		g.state.Failed = map[string]failure{}
	}
	if g.spool != "" {
		g.dirs = g.localDirs()
	}
	g.lookForPrograms()
	if g.all {
		clear(g.state.Images)
	}
	if g.spool != "" || !g.state.Sent.IsZero() { // Before the first report, Bilgewatch does not send the scanners.
		g.listDirs(ctx)
	}
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	rep.Failed = map[string]string{}
	for id, f := range g.state.Failed {
		rep.Failed[id] = f.Text
	}
	for _, d := range g.allDirs() {
		if s, ok := g.state.Dirs[d]; ok && s.ID != "" {
			rep.Dirs = append(rep.Dirs, imageTarget{Name: d, ImageID: s.ID})
		}
	}
	full, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if hash := hashOf(string(full)); hash != g.state.Report || g.again || time.Since(g.state.Sent) > g.beat() {
		// Bilgewatch needs some seconds after the registration.
		for i := 0; ; i++ {
			if err = g.post(ctx, "/v1/report", full); !fresh || i >= 6 || !errors.Is(err, errUnknownHost) {
				break
			}
			time.Sleep(g.pause)
		}
		if err != nil {
			return err
		}
		g.state.Report, g.state.Sent, g.again, g.all = hash, time.Now(), false, false
		if err := g.save(); err != nil {
			return err
		}
	}
	if rep.Docker && rep.Inventory == nil {
		return nil // Docker does not answer. Keep the lists for the next time.
	}
	// Without Docker, Bilgewatch deletes the lists. If Docker comes back, the agent sends them again.
	return g.sendImages(ctx, rep)
}

func (g *agent) beat() time.Duration {
	if g.spool != "" {
		return localBeat
	}
	return remoteBeat
}

// allDirs returns the directories of the user, then the places with programs that have no package.
func (g *agent) allDirs() []string {
	return append(slices.Clone(g.dirs), slices.DeleteFunc(slices.Clone(g.places), func(d string) bool { return slices.Contains(g.dirs, d) })...)
}

// listDirs makes the lists of the directories. Their contents can change, so it does this each day.
func (g *agent) listDirs(ctx context.Context) {
	if g.state.Dirs == nil {
		g.state.Dirs = map[string]dirState{}
	}
	maps.DeleteFunc(g.state.Dirs, func(d string, _ dirState) bool { return !slices.Contains(g.allDirs(), d) })
	for _, d := range g.allDirs() {
		if s, ok := g.state.Dirs[d]; ok && !g.again && s.Version == agentVersion() && time.Since(time.Unix(s.Time, 0)) < resend {
			f, bad := g.state.Failed[s.ID]
			if _, err := os.Stat(g.listFile(s.ID)); err == nil || s.ID == "" || bad && !f.again() {
				continue
			}
		}
		rep, err := g.prepare(ctx, 0, func(ctx context.Context, tmp string) (imageReport, error) {
			if !slices.Contains(g.dirs, d) {
				return g.app.listProgramDir(ctx, tmp, filepath.Join(g.root, d))
			}
			return g.app.listDir(ctx, tmp, filepath.Join(g.scanDir, d))
		})
		if ctx.Err() != nil {
			return
		}
		if err == nil && !slices.Contains(g.dirs, d) && rep.empty() {
			g.state.Dirs[d] = dirState{"", now(), agentVersion()}
			continue
		}
		if err == nil {
			rep.ImageID, err = contentHash(d, rep)
		}
		if err == nil {
			err = g.keepList(rep)
		}
		if err != nil {
			log.Printf("directory %s: %v", d, err)
			rep.ImageID = "sha256:" + hashOf(d)
			g.state.Failed[rep.ImageID] = failed(err)
		}
		g.state.Dirs[d] = dirState{rep.ImageID, now(), agentVersion()}
	}
}

// contentHash is the same if the packages and the results are the same. The file itself has a time and random numbers.
func contentHash(dir string, rep imageReport) (string, error) {
	var list struct {
		Components []struct{ Type, Name, Version, Purl string }
	}
	if err := json.Unmarshal(rep.List, &list); err != nil {
		return "", err
	}
	all := []string{}
	for _, c := range list.Components {
		all = append(all, fmt.Sprintf("%q", c))
	}
	var programs struct{ Artifacts []syftArtifact }
	if rep.Programs != nil {
		if err := json.Unmarshal(rep.Programs, &programs); err != nil {
			return "", err
		}
	}
	for _, p := range programs.Artifacts {
		all = append(all, fmt.Sprintf("%q", p))
	}
	slices.Sort(all)
	b, err := json.Marshal([]any{dir, all, rep.Checks})
	return "sha256:" + hashOf(string(b)), err
}

func (g *agent) keepList(rep imageReport) error {
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	path := g.listFile(rep.ImageID)
	if err := os.WriteFile(path+".part", b, 0o600); err != nil {
		os.Remove(path + ".part")
		return err
	}
	return os.Rename(path+".part", path)
}

func (g *agent) listFile(id string) string {
	return g.path("images", strings.TrimPrefix(id, "sha256:")+".json")
}

// save does nothing for the command "show", which has no folder. Root would write into the current folder of the user.
func (g *agent) save() error {
	if g.app.cfg.DataDir == "" {
		return nil
	}
	return writePrivate(g.path("state.json"), g.state)
}

// collect reads the system. An error of Docker is part of the report and does not stop the agent.
func (g *agent) collect(ctx context.Context) (agentReport, error) {
	rep := agentReport{Hostname: hostname(), Kernel: runningKernel(), Version: agentVersion(), Files: map[string][]byte{}, Programs: g.programs}
	for name, limit := range agentFiles {
		// Docker makes a folder for each path of the Compose file that does not exist on the server.
		if st, err := os.Stat(filepath.Join(g.root, name)); errors.Is(err, os.ErrNotExist) || err == nil && !st.Mode().IsRegular() {
			continue // checkFiles knows which files are necessary.
		}
		f, err := os.Open(filepath.Join(g.root, name))
		if err != nil {
			return rep, err
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if err != nil {
			return rep, err
		}
		rep.Files[name] = b
	}
	if err := checkFiles(rep.Files); err != nil && g.spool != "" {
		rep.Files = nil // The Compose file does not give these files to the agent.
	} else if err != nil {
		return rep, err
	}
	if rep.hasPackages() {
		rep.Updates = g.updates(rep.Files[dpkgStatus])
		rep.System = g.systemFiles(ctx)
		rep.Signs = g.hostSigns(ctx)
	}
	if _, err := os.Stat(g.docker); err != nil && g.spool == "" {
		return rep, nil
	}
	rep.Docker = true
	d := NewDocker(g.app.cfg.DockerHost)
	var err error
	for range 10 { // The service for the socket starts at the same time.
		if err = d.Ping(ctx); err == nil || ctx.Err() != nil {
			break
		}
		time.Sleep(g.pause / 10)
	}
	var inv *inventory
	if err == nil {
		inv, err = d.Inventory(ctx)
	}
	for i := 0; err == nil && i < len(inv.Images); i++ {
		if err = d.get(ctx, "/images/"+inv.Images[i].ImageID+"/json", nil, &inv.Images[i].Info); errors.Is(err, errNotFound) {
			err = nil // Somebody deleted the image at this moment. The next report does not have it.
		}
	}
	if err != nil {
		rep.DockerError = cutText(err.Error(), 300)
		return rep, nil
	}
	inv.Volumes = g.unusedVolumes(ctx, d)
	g.lookIntoContainers(ctx, d, inv)
	rep.Inventory = inv
	return rep, nil
}

func hostname() string { n, _ := os.Hostname(); return plain(n) }

func cutText(s string, n int) string { return strings.ToValidUTF8(s[:min(len(s), n)], "") }

// sendImages sends the contents of each image as a list of packages. The list of an image never changes,
// so the agent makes it only one time. It sends it again each day: Bilgewatch possibly lost it.
func (g *agent) sendImages(ctx context.Context, rep agentReport) error {
	todo, size := []string{}, map[string]int64{}
	all := rep.contents()
	for _, im := range all {
		if !slices.Contains(todo, im.ImageID) {
			todo = append(todo, im.ImageID)
		}
		size[im.ImageID] = im.Size
	}
	// Images with a container come first.
	used := map[string]bool{}
	for _, im := range all {
		used[im.ImageID] = used[im.ImageID] || len(im.Containers) > 0
	}
	slices.SortStableFunc(todo, func(a, b string) int { return cmp.Compare(b2i(used[b]), b2i(used[a])) })
	dirs := map[string]bool{}
	for _, d := range rep.Dirs {
		dirs[d.ImageID] = true
	}
	defer g.save()
	n := 0
	for _, id := range todo {
		if t := g.state.Images[id]; time.Since(time.Unix(t, 0)) < resend {
			continue
		}
		if f, ok := g.state.Failed[id]; ok && !f.again() {
			n++
			continue
		}
		b, err := os.ReadFile(g.listFile(id))
		if !dirs[id] { // The lists of the directories are ready, or they failed.
			b, err = g.imageList(ctx, id, size[id])
		} else if err != nil {
			n++
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			err = g.post(ctx, "/v1/image", b)
			var no refused
			if err != nil && (!errors.As(err, &no) || no.code != 400 && no.code != 413) {
				return fmt.Errorf("image %s: %w", id, err) // The next images would have the same problem.
			}
			if err != nil { // Bilgewatch does not take this list. The other images must not wait for it.
				os.Remove(g.listFile(id))
			}
		}
		if err != nil {
			log.Printf("image %s: %v", id, err)
			g.state.Failed[id] = failed(err)
			n++
			continue
		}
		delete(g.state.Failed, id)
		g.more = g.spool != "" // The local agent looks for new containers before the next image.
		g.state.Images[id] = now()
		if err := g.save(); err != nil {
			return err
		}
		if g.more {
			break
		}
	}
	maps.DeleteFunc(g.state.Images, func(id string, _ int64) bool { return !slices.Contains(todo, id) })
	maps.DeleteFunc(g.state.Failed, func(id string, _ failure) bool { return !slices.Contains(todo, id) })
	keep := func(name string) bool { return slices.Contains(todo, "sha256:"+strings.TrimSuffix(name, ".json")) }
	for _, d := range []string{"images", "sbom"} {
		es, _ := os.ReadDir(g.path(d))
		for _, e := range es {
			if !keep(e.Name()) {
				os.RemoveAll(g.path(d, e.Name()))
			}
		}
	}
	if n > 0 {
		return fmt.Errorf("%d images or directories have no list", n)
	}
	return g.save()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// imageList returns the list from the disk, or it makes the list.
func (g *agent) imageList(ctx context.Context, id string, size int64) ([]byte, error) {
	if !imageID.MatchString(id) {
		return nil, errors.New("the ID of the image is not valid")
	}
	if b, err := os.ReadFile(g.listFile(id)); err == nil {
		if v, _ := os.ReadFile(g.path("tools.txt")); string(v) == agentVersion() {
			return b, nil
		}
	}
	rep, err := g.prepare(ctx, size, func(ctx context.Context, tmp string) (imageReport, error) { return g.app.listImage(ctx, tmp, id) })
	if err != nil {
		return nil, err
	}
	if err := g.keepList(rep); err != nil {
		return nil, err
	}
	return os.ReadFile(g.listFile(id))
}

// prepare gets the scanners and a temporary folder, and starts the function that makes a list.
func (g *agent) prepare(ctx context.Context, size int64, list func(context.Context, string) (imageReport, error)) (none imageReport, err error) {
	tools, err := g.tools(ctx)
	if err != nil {
		return none, err
	}
	// A list from an older scanner is not good enough.
	if b, _ := os.ReadFile(g.path("tools.txt")); string(b) != agentVersion() {
		for _, d := range []string{"images", "sbom", "cache/fanal"} { // The large database for Java stays.
			if err := os.RemoveAll(g.path(d)); err != nil {
				return none, err
			}
			if err := os.MkdirAll(g.path(d), 0o700); err != nil {
				return none, err
			}
		}
		if err := os.WriteFile(g.path("tools.txt"), []byte(agentVersion()), 0o600); err != nil {
			return none, err
		}
	}
	if free, ok := freeSpace(g.path()); ok {
		if need := size + size/5 + minFree; free < need {
			return none, fmt.Errorf("not enough disk space: the agent needs approximately %d MB, but only %d MB are free", need>>20, free>>20)
		}
	}
	tmp, err := os.MkdirTemp(g.path("tmp"), "image-")
	if err != nil {
		return none, err
	}
	defer os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	ctx, stop := g.app.watchDisk(ctx) // For example, the database for Java is large.
	defer stop(nil)
	if g.spool == "" {
		os.Setenv("PATH", tools)
	}
	rep, err := list(ctx, tmp)
	if errors.Is(context.Cause(ctx), errDiskFull) {
		return none, errDiskFull
	}
	if err != nil {
		return none, listError{err}
	}
	return rep, nil
}

// listImage reads a local image. The agent looks for secrets itself, so that no file leaves
// the host. The format CycloneDX comes first: only then does Trivy load its database for Java if an image needs
// it. The second call takes the layers from the cache of the first one.
func (a *App) listImage(ctx context.Context, tmp, id string) (rep imageReport, err error) {
	rep, err = a.listFiles(ctx, tmp, []string{"image", "--image-src", "docker"}, []string{"--scanners", "secret", "--image-config-scanners", "misconfig"}, id)
	if err != nil {
		return rep, err
	}
	rep.ImageID = id
	programs, err := a.listPrograms(ctx, tmp, target{Kind: "image", ImageID: id}, id)
	if err != nil {
		return rep, err
	}
	rep.Programs, err = os.ReadFile(programs)
	return rep, err
}

// listDir reads a directory. Its ID comes later.
func (a *App) listDir(ctx context.Context, tmp, dir string) (imageReport, error) {
	return a.listFiles(ctx, tmp, []string{"filesystem"}, []string{"--scanners", "secret,misconfig"}, dir)
}

func (a *App) listFiles(ctx context.Context, tmp string, kind, checks []string, what string) (rep imageReport, err error) {
	list, meta := filepath.Join(tmp, "list.json"), filepath.Join(tmp, "meta.json")
	args := append(kind, "--quiet", "--disable-telemetry", "--skip-version-check", "--timeout", "30m")
	if err := a.runTrivy(ctx, tmp, append(slices.Clone(args), "--format", "cyclonedx", "--output", list, what)); err != nil {
		return rep, err
	}
	if err := a.runTrivy(ctx, tmp, append(append(slices.Clone(args), checks...), "--format", "json", "--output", meta, what)); err != nil {
		return rep, err
	}
	b, err := os.ReadFile(list)
	if err != nil {
		return rep, err
	}
	if rep.List, err = withoutLabels(b); err != nil {
		return rep, err
	}
	f, err := os.Open(meta)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	r, err := parseReport(f)
	if err != nil {
		return rep, err
	}
	rep.Meta, rep.Checks = r.Metadata, []rResult{}
	for i := range rep.Meta.ImageConfig.History { // Build arguments can have passwords. They stay on the server.
		h := &rep.Meta.ImageConfig.History[i]
		h.CreatedBy = cutText(hideValues(h.CreatedBy), 4000)
	}
	for _, x := range r.Results {
		x.Misconfs = slices.DeleteFunc(x.Misconfs, func(m rMisconf) bool { return m.Status != "" && m.Status != "FAIL" })
		if x.Packages, x.Vulns = nil, nil; len(x.Secrets)+len(x.Misconfs) > 0 {
			for i := range x.Secrets {
				x.Secrets[i].Match = "" // The text around the secret stays here too.
			}
			rep.Checks = append(rep.Checks, x)
		}
	}
	return rep, nil
}

// withoutLabels removes the labels of the image from the list. They can have internal data.
func withoutLabels(b []byte) (json.RawMessage, error) {
	var doc, meta, image rawObject
	var props []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	err := json.Unmarshal(b, &doc)
	if err == nil {
		err = errors.Join(decode(doc, "metadata", &meta), decode(meta, "component", &image), decode(image, "properties", &props))
	}
	if err != nil || props == nil {
		return b, err
	}
	props = slices.DeleteFunc(props, func(p struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}) bool {
		return strings.Contains(p.Name, ":Labels:")
	})
	err = errors.Join(encode(image, "properties", props), encode(meta, "component", image), encode(doc, "metadata", meta))
	if err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// tools returns the folder with Trivy and Syft. It tries only one time in each run.
func (g *agent) tools(ctx context.Context) (string, error) {
	if g.bin == "" && g.binErr == nil {
		g.bin, g.binErr = g.loadTools(ctx)
	}
	return g.bin, g.binErr
}

// loadTools loads the scanners from Bilgewatch if they are not there.
func (g *agent) loadTools(ctx context.Context) (string, error) {
	if g.spool != "" {
		return "", nil // They are a part of the image.
	}
	dir := g.path("bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, t := range [][2]string{{"trivy", trivyHash}, {"syft", syftHash}} {
		name, want := t[0], t[1]
		if len(want) != 64 {
			return "", errors.New("this build of the agent cannot read images")
		}
		file := filepath.Join(dir, name)
		if h, err := fileHash(file); err == nil && h == want {
			continue
		}
		log.Printf("load %s from %s", name, g.url)
		if err := g.load(ctx, "/agent/"+name+"?sha256="+want, file+".part"); err != nil {
			return "", err
		}
		h, err := fileHash(file + ".part")
		if err != nil {
			return "", err
		}
		if h != want {
			os.Remove(file + ".part")
			return "", fmt.Errorf("the file %s does not have the correct checksum. Update the agent", name)
		}
		if err := os.Rename(file+".part", file); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

func (g *agent) load(ctx context.Context, path, file string) error {
	r, err := g.call(ctx, "GET", path, nil, nil)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	w, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, io.LimitReader(r.Body, 1<<30))
	return errors.Join(err, w.Close())
}

func (g *agent) post(ctx context.Context, path string, body []byte, hdr ...string) error {
	if g.spool != "" {
		name := "report-0.json"
		if path == "/v1/image" {
			name = "image-0-" + rand.Text() + ".json"
		}
		return g.put(name, body)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write(body)
	if err := z.Close(); err != nil {
		return err
	}
	r, err := g.call(ctx, "POST", path, b.Bytes(), hdr)
	if err != nil {
		return err
	}
	return r.Body.Close()
}

// call tries again if the network or the server has a problem for a short time.
func (g *agent) call(ctx context.Context, method, path string, body []byte, hdr []string) (*http.Response, error) {
	var last error
	for i := range 4 {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(g.pause << i):
			}
		}
		r, err := http.NewRequestWithContext(ctx, method, g.url+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+g.token)
		for j := 0; j < len(hdr); j += 2 {
			r.Header.Set(hdr[j], hdr[j+1])
		}
		w, err := g.cl.Do(r)
		if err != nil {
			last = err
			continue
		}
		if w.StatusCode == 200 {
			return w, nil
		}
		b, _ := io.ReadAll(io.LimitReader(w.Body, 300))
		w.Body.Close()
		msg := strings.TrimSpace(notPrintable.ReplaceAllString(string(b), " "))
		last = refused{w.StatusCode, fmt.Sprintf("%s answers with %d: %s", g.url, w.StatusCode, msg)}
		if w.StatusCode == 401 {
			return nil, fmt.Errorf("%w (%s)", errUnknownHost, msg)
		}
		if w.StatusCode < 500 { // Also 429: the next run is in one hour.
			return nil, last
		}
	}
	return nil, last
}

// refused is an answer of Bilgewatch or nginx with an error code.
type refused struct {
	code int
	msg  string
}

func (r refused) Error() string { return r.msg }

var notPrintable = regexp.MustCompile(`[^ -~]+`)

// ---- Installation ----

func showAgent(ctx context.Context, out io.Writer) error {
	g := &agent{app: &App{cfg: Config{DockerHost: "unix://" + dockerSock}}, root: "/", docker: dockerSock, pause: time.Second}
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "The agent sends:\n  Host name: %s\n  Kernel: %s\n", rep.Hostname, rep.Kernel)
	for n, b := range rep.Files {
		fmt.Fprintf(out, "  File: /%s (%d bytes)\n", n, len(b))
	}
	if !rep.hasPackages() {
		fmt.Fprintln(out, "This server has no dpkg. The agent examines only images and containers.")
	}
	if rep.Updates != nil {
		fmt.Fprintf(out, "  %d packages with an available update, and %d packages without a source\n", len(rep.Updates.Items), len(rep.Updates.Orphans))
	}
	if rep.Updates != nil {
		fmt.Fprintf(out, "  %d package sources: the name of the server and the time of its last answer\n", len(rep.Updates.Sources))
	}
	if rep.System != nil {
		fmt.Fprintf(out, "  The names of system files that are different from their package: %d\n", len(rep.System.Changed))
	}
	fmt.Fprintf(out, "  The names and paths of possible backdoors: %d\n", len(rep.Signs))
	for _, p := range rep.Programs {
		fmt.Fprintf(out, "  Program without a package: %s\n", p.Path)
	}
	switch {
	case !rep.Docker:
		fmt.Fprintln(out, "There is no Docker on this server.")
	case rep.Inventory == nil:
		fmt.Fprintf(out, "Docker does not answer: %s\nTo see the Docker data, start this command as root.\n", rep.DockerError)
	default:
		fmt.Fprintf(out, "  %d images with their package lists\n  %d containers with their settings, but without their environment variables\n", len(rep.Inventory.Images), len(rep.Inventory.Containers))
	}
	return nil
}

func command(name string, args ...string) error {
	b, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(b)))
	}
	return nil
}

func needRoot() error {
	if os.Getuid() != 0 {
		return errors.New("start this command as root")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("systemd is necessary")
	}
	// Root must not use programs from a folder of a normal user.
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	b, err := exec.Command("systemctl", "--version").Output()
	if err != nil {
		return err
	}
	var v int
	if fmt.Sscanf(string(b), "systemd %d", &v); v < 247 {
		return fmt.Errorf("systemd 247 or newer is necessary, for example Debian 11, Ubuntu 22.04 or Rocky Linux 9. This server has version %d", v)
	}
	return nil
}

func installAgent(ctx context.Context, url, code string) (err error) {
	if err := needRoot(); err != nil {
		return err
	}
	if !agentURL.MatchString(url) || !agentSecret.MatchString(code) {
		return errors.New("the address or the code is not valid")
	}
	if _, err := os.Lstat(agentEtc); err == nil {
		return errors.New("the agent is already installed. To register the server again, first start: " + agentBinary + " uninstall")
	}
	// All of these must be new, because a failed installation deletes them.
	if command("getent", "passwd", agentUser) == nil || command("getent", "group", agentUser) == nil {
		return errors.New("the user or the group " + agentUser + " already exists. Remove it first")
	}
	for _, d := range []string{agentBinary, agentState} {
		if _, err := os.Lstat(d); err == nil {
			return errors.New("the path " + d + " already exists. Remove it first")
		}
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	g := &agent{app: &App{}, url: url, token: hex.EncodeToString(secret), root: "/", docker: "", cl: agentClient(), pause: 2 * time.Second}
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	if !rep.hasPackages() {
		if _, err := os.Stat(dockerSock); err != nil {
			return errors.New("this server has no dpkg and no Docker, so there is nothing to examine. Without dpkg, only images and containers are possible")
		}
		fmt.Println("This server has no dpkg. Bilgewatch examines only its images and containers, but not the packages of the server.")
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	// Prepare all that can fail before the registration, because the code is valid only one time.
	defer func() {
		if err != nil {
			removeAgent()
		}
	}()
	if err := command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", agentUser); err != nil {
		return err
	}
	if err := os.Mkdir(agentEtc, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(agentEtc+"/token", []byte(g.token+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeAgentFiles(url); err != nil {
		return err
	}
	if err := g.post(ctx, "/v1/enroll", body, "X-Enroll-Code", code); err != nil {
		return err
	}
	if err := command("systemctl", "enable", "--now", "--quiet", "bilgewatch-agent.timer"); err != nil {
		return err
	}
	if err := command("systemctl", "start", "--no-block", "bilgewatch-agent.service"); err != nil {
		return err
	}
	fmt.Println("The server is registered. Now accept it in Bilgewatch on the page Hosts.")
	return nil
}

func updateAgent() error {
	if err := needRoot(); err != nil {
		return err
	}
	b, err := os.ReadFile(agentEtc + "/url")
	if err != nil {
		return errors.New("the agent is not installed")
	}
	url := strings.TrimSpace(string(b))
	if !agentURL.MatchString(url) {
		return errors.New("the address in " + agentEtc + "/url is not valid")
	}
	if err := writeAgentFiles(url); err != nil {
		return err
	}
	if err := command("systemctl", "restart", "bilgewatch-agent.timer"); err != nil {
		return err
	}
	if err := command("systemctl", "start", "--no-block", "bilgewatch-agent.service"); err != nil {
		return err
	}
	fmt.Println("The agent is up to date.")
	return nil
}

func uninstallAgent() error {
	if err := needRoot(); err != nil {
		return err
	}
	if err := removeAgent(); err != nil {
		return err
	}
	fmt.Println("The agent is removed. Also delete the host in Bilgewatch.")
	return nil
}

func removeAgent() error {
	for _, u := range []string{".timer", ".service", "-docker.service"} {
		if _, err := os.Stat(agentUnit + u); err == nil {
			if err := command("systemctl", "disable", "--now", "--quiet", filepath.Base(agentUnit)+u); err != nil {
				log.Print(err)
			}
			if err := os.Remove(agentUnit + u); err != nil {
				return err
			}
		}
	}
	err := command("systemctl", "daemon-reload")
	for _, d := range []string{agentEtc, agentBinary, agentState} {
		err = errors.Join(err, os.RemoveAll(d))
	}
	err = errors.Join(err, os.RemoveAll(agentUnit+".service.d")) // For example the list of directories
	if command("getent", "passwd", agentUser) == nil {
		err = errors.Join(err, command("userdel", agentUser))
	}
	return err
}

// writeAgentFiles writes the program and the units. Only root can change them.
func writeAgentFiles(url string) error {
	if err := os.WriteFile(agentEtc+"/url", []byte(url+"\n"), 0o600); err != nil {
		return err
	}
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer src.Close()
	os.Remove(agentBinary + ".part")
	w, err := os.OpenFile(agentBinary+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, src)
	// The umask must not make the files unreadable for the user of the agent.
	if err := errors.Join(err, w.Chmod(0o755), w.Close(), os.Rename(agentBinary+".part", agentBinary)); err != nil {
		return err
	}
	for name, text := range agentUnits(url) {
		if err := os.WriteFile(agentUnit+name, []byte(text), 0o644); err != nil {
			return err
		}
		if err := os.Chmod(agentUnit+name, 0o644); err != nil {
			return err
		}
	}
	return command("systemctl", "daemon-reload")
}

const unitLimits = `PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
`

func agentUnits(url string) map[string]string {
	return map[string]string{
		".service": `[Unit]
Description=Send the packages of this server to Bilgewatch
Wants=network-online.target bilgewatch-agent-docker.service
After=network-online.target bilgewatch-agent-docker.service

[Service]
Type=oneshot
ExecStart=` + agentBinary + ` send
Environment=BILGEWATCH_URL=` + url + `
User=` + agentUser + `
Group=` + agentUser + `
LoadCredential=token:` + agentEtc + `/token
StateDirectory=bilgewatch-agent
StateDirectoryMode=0700
TimeoutStartSec=6h
Nice=10
IOSchedulingClass=idle
MemoryMax=4G
TasksMax=256
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
` + unitLimits,
		// Root is necessary for the socket of Docker, but this service has no network and no other rights.
		"-docker.service": `[Unit]
Description=Read-only access to Docker for the Bilgewatch agent
ConditionPathExists=` + dockerSock + `
StopWhenUnneeded=yes

[Service]
ExecStart=` + agentBinary + ` docker-proxy
User=root
Group=` + agentUser + `
RuntimeDirectory=bilgewatch-agent
RuntimeDirectoryMode=0750
PrivateNetwork=yes
MemoryMax=512M
TasksMax=64
RestrictAddressFamilies=AF_UNIX
` + unitLimits,
		".timer": `[Unit]
Description=Send the packages of this server to Bilgewatch each hour

[Timer]
OnCalendar=hourly
RandomizedDelaySec=20min
Persistent=true

[Install]
WantedBy=timers.target
`,
	}
}
