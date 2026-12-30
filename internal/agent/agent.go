// Package agent examines a server and sends a report. It also has the format of the report, and the read-only proxy for the
// Docker socket. The server can use this package, but this package must not use the server.
package agent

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
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

// The agent runs on other servers. It is this same program with the name "bilgewatch-agent".
// A timer starts it each hour. It sends the installed packages of the system, and if Docker is there,
// also the images and containers. It opens no port and accepts no commands from Bilgewatch.
//
// The agent has its own user without rights. It never sees the Docker socket: a second service gives it
// only the calls that read (see RunProxy). This service starts only if Docker is there.

// The build sets the hashes of the scanners. The agent does not start a different file.
var TrivyHash, SyftHash string

// Protocol changes if servers must get a new agent. A new Trivy or Syft is not a reason: the list
// of packages from an older version is still good.
const Protocol = "3"

// agentRevision goes up with each other change of the agent that the servers must get. TestAgentRevision
// tells if somebody forgot it.
const agentRevision = 10

func Version() string {
	return fmt.Sprintf("%s-%s-%s-%d", Protocol, TrivyHash[:min(8, len(TrivyHash))], SyftHash[:min(8, len(SyftHash))], agentRevision)
}

// Behind tells if the agent of a server has an earlier revision. The first agents had no revision.
func Behind(version string) bool {
	p := strings.Split(version, "-")
	if p[0] != Protocol {
		return false // It is too old, and this has its own message.
	}
	return Number(version) < agentRevision
}

func Number(version string) (n int) {
	if p := strings.Split(version, "-"); len(p) > 3 {
		n, _ = strconv.Atoi(p[3])
	}
	return n
}

const (
	agentState = "/var/lib/bilgewatch-agent"
)

const (
	agentSocket = "/run/bilgewatch-agent/docker.sock"
)

const (
	dockerSock = "/var/run/docker.sock"
)

const (
	resend = 20 * time.Hour
)

const (
	remoteBeat = 5 * time.Hour // An agent sends a report after this time also without a change. See silentHours.
)

var errUnknownHost = errors.New("Bilgewatch refused this server")

type Agent struct {
	Run   scan.Runner
	URL   string
	Token string
	Root  string // "/", other in tests.
	dirs  []string
	// Only for the local agent, see local.go.
	Spool, ScanDir   string
	Again, all, more bool
	Docker           string // The socket of Docker, only to see if it is there.
	HTTP             *http.Client
	State            sentState
	Pause            time.Duration
	Bin              string
	BinErr           error
	programs         []Program // See programs.go.
	places           []string
	looked           time.Time
	aptKey           string // The state of the files for aptList.
	aptList          UpdateList
	aptDate          time.Time         // The distribution signed the newest list at this time.
	Ports            string            // The socket of RunPorts, only for the local agent. See services.go.
	owners           map[string]string // The package of each unit
	ownersAt         time.Time
	servicesErr      string
	hardeningErr     string
	restartsErr      string
	restartsDpkg     time.Time // The time of the packages for State.Restarts
}

type sentState struct {
	Report string              `json:"report"` // The hash of the last report.
	Sent   time.Time           `json:"sent"`
	Images map[string]int64    `json:"images"` // The time of the last upload.
	Failed map[string]failure  `json:"failed"`
	Dirs   map[string]dirState `json:"dirs"`

	Volumes   map[string]int64 `json:"volumes,omitempty"` // The size of each volume
	VolumesAt int64            `json:"volumes_at,omitempty"`

	System     *Integrity                  `json:"system,omitempty"`
	SystemAt   int64                       `json:"system_at,omitempty"`
	Signs      []Sign                      `json:"signs,omitzero"`
	SignsAt    int64                       `json:"signs_at,omitempty"`
	SignsTry   int64                       `json:"signs_try,omitempty"`
	Containers map[string]CheckedContainer `json:"containers,omitempty"`
	Services   []Service                   `json:"services,omitzero"`
	ServicesAt int64                       `json:"services_at,omitempty"`
	Restarts   *Restarts                   `json:"restarts,omitempty"`
	RestartsAt int64                       `json:"restarts_at,omitempty"`
}

type failure struct {
	Text    string `json:"text"`
	Time    int64  `json:"time"`
	Version string `json:"version"`
}

// again tells if the agent must try this again now. Each try can need much time.
func (f failure) again() bool {
	return time.Since(time.Unix(f.Time, 0)) > resend || f.Version != Version()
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
	f := failure{Text: common.CutText(err.Error(), 500), Version: Version()}
	var slow listError
	var no refused
	if errors.As(err, &slow) || errors.As(err, &no) {
		f.Time = common.Now()
	}
	return f
}

func Main(ctx context.Context, args []string) error {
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
		return g.Send(ctx)
	case cmd == "docker-proxy" && len(args) == 0:
		return RunProxy(ctx, dockerSock, agentSocket, "", 0o660)
	}
	return errors.New("use: bilgewatch-agent show | install <url> | update | uninstall")
}

func HTTPClient() *http.Client {
	return &http.Client{
		Timeout:       20 * time.Minute,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 5 * time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("a redirect is not permitted") }, // The token must not go to a different server.
	}
}

func newAgent(url, tokenFile, state string) (*Agent, error) {
	if !URLFormat.MatchString(url) {
		return nil, errors.New("the address must start with https://")
	}
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	if state == "" {
		return nil, errors.New("start the agent with: systemctl start bilgewatch-agent")
	}
	g := &Agent{Run: scan.Runner{DataDir: state, DockerHost: "unix://" + agentSocket}, URL: url, Token: strings.TrimSpace(string(b)), Root: "/", Docker: dockerSock, HTTP: HTTPClient(), Pause: 10 * time.Second}
	return g, nil
}

func (g *Agent) path(p ...string) string {
	return filepath.Join(append([]string{g.Run.DataDir}, p...)...)
}

func (g *Agent) Send(ctx context.Context) error {
	os.RemoveAll(g.path("tmp"))
	for _, d := range []string{"tmp", "sbom", "images"} {
		if err := os.MkdirAll(g.path(d), 0o700); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(g.path("state.json"))
	fresh := errors.Is(err, os.ErrNotExist)
	if err == nil {
		err = json.Unmarshal(b, &g.State)
	}
	if err != nil && !fresh {
		log.Printf("the state is not readable, start from zero: %v", err)
	}
	if g.State.Images == nil {
		g.State.Images = map[string]int64{}
	}
	if g.State.Failed == nil {
		g.State.Failed = map[string]failure{}
	}
	if g.Spool != "" {
		g.dirs = g.localDirs()
	}
	g.lookForPrograms()
	if g.all {
		clear(g.State.Images)
	}
	if g.Spool != "" || !g.State.Sent.IsZero() { // Before the first report, Bilgewatch does not send the scanners.
		g.listDirs(ctx)
	}
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	rep.Failed = map[string]string{}
	for id, f := range g.State.Failed {
		rep.Failed[id] = f.Text
	}
	for _, d := range g.allDirs() {
		if s, ok := g.State.Dirs[d]; ok && s.ID != "" {
			rep.Dirs = append(rep.Dirs, docker.Image{Name: d, ImageID: s.ID})
		}
	}
	full, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if hash := common.HashOf(string(full)); hash != g.State.Report || g.Again || time.Since(g.State.Sent) > g.beat() {
		// Bilgewatch needs some seconds after the registration.
		for i := 0; ; i++ {
			if err = g.Post(ctx, "/v1/report", full); !fresh || i >= 6 || !errors.Is(err, errUnknownHost) {
				break
			}
			time.Sleep(g.Pause)
		}
		if err != nil {
			return err
		}
		g.State.Report, g.State.Sent, g.Again, g.all = hash, time.Now(), false, false
		if err := g.Save(); err != nil {
			return err
		}
	}
	if rep.Docker && rep.Inventory == nil {
		return nil // Docker does not answer. Keep the lists for the next time.
	}
	// Without Docker, Bilgewatch deletes the lists. If Docker comes back, the agent sends them again.
	return g.sendImages(ctx, rep)
}

func (g *Agent) beat() time.Duration {
	if g.Spool != "" {
		return localBeat
	}
	return remoteBeat
}

// allDirs returns the directories of the user, then the places with programs that have no package.
func (g *Agent) allDirs() []string {
	return append(slices.Clone(g.dirs), slices.DeleteFunc(slices.Clone(g.places), func(d string) bool { return slices.Contains(g.dirs, d) })...)
}

// listDirs makes the lists of the directories. Their contents can change, so it does this each day.
func (g *Agent) listDirs(ctx context.Context) {
	if g.State.Dirs == nil {
		g.State.Dirs = map[string]dirState{}
	}
	maps.DeleteFunc(g.State.Dirs, func(d string, _ dirState) bool { return !slices.Contains(g.allDirs(), d) })
	for _, d := range g.allDirs() {
		if s, ok := g.State.Dirs[d]; ok && !g.Again && s.Version == Version() && time.Since(time.Unix(s.Time, 0)) < resend {
			f, bad := g.State.Failed[s.ID]
			if _, err := os.Stat(g.listFile(s.ID)); err == nil || s.ID == "" || bad && !f.again() {
				continue
			}
		}
		rep, err := g.prepare(ctx, 0, func(ctx context.Context, tmp string) (ImageReport, error) {
			if !slices.Contains(g.dirs, d) {
				dir := filepath.Join(g.Root, d)
				if strings.HasPrefix(d, "/snap/") {
					var err error
					if dir, err = filepath.EvalSymlinks(filepath.Join(dir, "current")); err != nil {
						return ImageReport{}, err
					}
				}
				return g.listProgramDir(ctx, tmp, dir)
			}
			return g.listDir(ctx, tmp, filepath.Join(g.ScanDir, d))
		})
		if ctx.Err() != nil {
			return
		}
		if err == nil && !slices.Contains(g.dirs, d) && rep.empty() {
			g.State.Dirs[d] = dirState{"", common.Now(), Version()}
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
			rep.ImageID = "sha256:" + common.HashOf(d)
			g.State.Failed[rep.ImageID] = failed(err)
		}
		g.State.Dirs[d] = dirState{rep.ImageID, common.Now(), Version()}
	}
}

// contentHash is the same if the packages and the results are the same. The file itself has a time and random numbers.
func contentHash(dir string, rep ImageReport) (string, error) {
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
	var programs struct{ Artifacts []scan.SyftArtifact }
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
	return "sha256:" + common.HashOf(string(b)), err
}

func (g *Agent) keepList(rep ImageReport) error {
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

func (g *Agent) listFile(id string) string {
	return g.path("images", strings.TrimPrefix(id, "sha256:")+".json")
}

// save does nothing for the command "show", which has no folder. Root would write into the current folder of the user.
func (g *Agent) Save() error {
	if g.Run.DataDir == "" {
		return nil
	}
	return common.WritePrivate(g.path("state.json"), g.State)
}

// collect reads the system. An error of Docker is part of the report and does not stop the agent.
func (g *Agent) collect(ctx context.Context) (Report, error) {
	rep := Report{Hostname: hostname(), Kernel: runningKernel(), Version: Version(), Files: map[string][]byte{}, Programs: g.programs}
	for name, limit := range Files {
		// Docker makes a folder for each path of the Compose file that does not exist on the server.
		if st, err := os.Stat(filepath.Join(g.Root, name)); errors.Is(err, os.ErrNotExist) || err == nil && !st.Mode().IsRegular() {
			continue // checkFiles knows which files are necessary.
		}
		f, err := os.Open(filepath.Join(g.Root, name))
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
	if err := checkFiles(rep.Files); err != nil && g.Spool != "" {
		rep.Files = nil // The Compose file does not give these files to the agent.
	} else if err != nil {
		return rep, err
	}
	if rep.HasPackages() {
		rep.Updates = g.updates(rep.Files[DpkgStatus])
		rep.System = g.SystemFiles(ctx)
		rep.Signs = g.hostSigns(ctx)
		rep.Services = g.services(ctx)
		rep.Hardening = g.hardening(ctx)
		rep.Restarts = g.restarts()
	}
	if _, err := os.Stat(g.Docker); err != nil && g.Spool == "" {
		return rep, nil
	}
	rep.Docker = true
	d := docker.New(g.Run.DockerHost)
	var err error
	for range 10 { // The service for the socket starts at the same time.
		if err = d.Ping(ctx); err == nil || ctx.Err() != nil {
			break
		}
		time.Sleep(g.Pause / 10)
	}
	var inv *docker.Inventory
	if err == nil {
		inv, err = d.Inventory(ctx)
	}
	for i := 0; err == nil && i < len(inv.Images); i++ {
		if err = d.Get(ctx, "/images/"+inv.Images[i].ImageID+"/json", nil, &inv.Images[i].Info); errors.Is(err, docker.ErrNotFound) {
			err = nil // Somebody deleted the image at this moment. The next report does not have it.
		}
	}
	if err != nil {
		rep.DockerError = common.CutText(err.Error(), 300)
		return rep, nil
	}
	inv.Volumes = g.unusedVolumes(ctx, d)
	g.lookIntoContainers(ctx, d, inv)
	rep.Inventory = inv
	return rep, nil
}

func hostname() string { n, _ := os.Hostname(); return plain(n) }

// sendImages sends the contents of each image as a list of packages. The list of an image never changes,
// so the agent makes it only one time. It sends it again each day: Bilgewatch possibly lost it.
func (g *Agent) sendImages(ctx context.Context, rep Report) error {
	todo, size := []string{}, map[string]int64{}
	all := rep.Contents()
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
	slices.SortStableFunc(todo, func(a, b string) int { return cmp.Compare(common.BoolInt(used[b]), common.BoolInt(used[a])) })
	dirs := map[string]bool{}
	for _, d := range rep.Dirs {
		dirs[d.ImageID] = true
	}
	defer g.Save()
	n := 0
	for _, id := range todo {
		if t := g.State.Images[id]; time.Since(time.Unix(t, 0)) < resend {
			continue
		}
		if f, ok := g.State.Failed[id]; ok && !f.again() {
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
			err = g.Post(ctx, "/v1/image", b)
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
			g.State.Failed[id] = failed(err)
			n++
			continue
		}
		delete(g.State.Failed, id)
		g.more = g.Spool != "" // The local agent looks for new containers before the next image.
		g.State.Images[id] = common.Now()
		if err := g.Save(); err != nil {
			return err
		}
		if g.more {
			break
		}
	}
	maps.DeleteFunc(g.State.Images, func(id string, _ int64) bool { return !slices.Contains(todo, id) })
	maps.DeleteFunc(g.State.Failed, func(id string, _ failure) bool { return !slices.Contains(todo, id) })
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
	return g.Save()
}

// imageList returns the list from the disk, or it makes the list.
func (g *Agent) imageList(ctx context.Context, id string, size int64) ([]byte, error) {
	if !ImageID.MatchString(id) {
		return nil, errors.New("the ID of the image is not valid")
	}
	if b, err := os.ReadFile(g.listFile(id)); err == nil {
		if v, _ := os.ReadFile(g.path("tools.txt")); string(v) == Version() {
			return b, nil
		}
	}
	rep, err := g.prepare(ctx, size, func(ctx context.Context, tmp string) (ImageReport, error) { return g.listImage(ctx, tmp, id) })
	if err != nil {
		return nil, err
	}
	if err := g.keepList(rep); err != nil {
		return nil, err
	}
	return os.ReadFile(g.listFile(id))
}

// prepare gets the scanners and a temporary folder, and starts the function that makes a list.
func (g *Agent) prepare(ctx context.Context, size int64, list func(context.Context, string) (ImageReport, error)) (none ImageReport, err error) {
	tools, err := g.tools(ctx)
	if err != nil {
		return none, err
	}
	// A list from an older scanner is not good enough.
	if b, _ := os.ReadFile(g.path("tools.txt")); string(b) != Version() {
		for _, d := range []string{"images", "sbom", "cache/fanal"} { // The large database for Java stays.
			if err := os.RemoveAll(g.path(d)); err != nil {
				return none, err
			}
			if err := os.MkdirAll(g.path(d), 0o700); err != nil {
				return none, err
			}
		}
		if err := os.WriteFile(g.path("tools.txt"), []byte(Version()), 0o600); err != nil {
			return none, err
		}
	}
	if free, ok := scan.FreeSpace(g.path()); ok {
		if need := size + size/5 + scan.MinFree; free < need {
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
	ctx, stop := g.Run.WatchDisk(ctx) // For example, the database for Java is large.
	defer stop(nil)
	if g.Spool == "" {
		os.Setenv("PATH", tools)
	}
	rep, err := list(ctx, tmp)
	if errors.Is(context.Cause(ctx), scan.ErrDiskFull) {
		return none, scan.ErrDiskFull
	}
	if err != nil {
		return none, listError{err}
	}
	return rep, nil
}

// listImage reads a local image. The agent looks for secrets itself, so that no file leaves
// the host. The format CycloneDX comes first: only then does Trivy load its database for Java if an image needs
// it. The second call takes the layers from the cache of the first one.
func (g *Agent) listImage(ctx context.Context, tmp, id string) (rep ImageReport, err error) {
	rep, err = g.listFiles(ctx, tmp, []string{"image", "--image-src", "docker"}, []string{"--scanners", "secret", "--image-config-scanners", "misconfig"}, id)
	if err != nil {
		return rep, err
	}
	rep.ImageID = id
	programs := g.Run.SbomPath(id)
	if err := g.Run.ListPrograms(ctx, tmp, "docker:"+id, programs, ""); err != nil {
		return rep, err
	}
	rep.Programs, err = os.ReadFile(programs)
	return rep, err
}

// listDir reads a directory. Its ID comes later.
func (g *Agent) listDir(ctx context.Context, tmp, dir string) (ImageReport, error) {
	return g.listFiles(ctx, tmp, []string{"filesystem"}, []string{"--scanners", "secret,misconfig"}, dir)
}

func (g *Agent) listFiles(ctx context.Context, tmp string, kind, checks []string, what string) (rep ImageReport, err error) {
	list, meta := filepath.Join(tmp, "list.json"), filepath.Join(tmp, "meta.json")
	args := append(kind, "--quiet", "--disable-telemetry", "--skip-version-check", "--timeout", "30m")
	if err := g.Run.Trivy(ctx, tmp, append(slices.Clone(args), "--format", "cyclonedx", "--output", list, what)); err != nil {
		return rep, err
	}
	if err := g.Run.Trivy(ctx, tmp, append(append(slices.Clone(args), checks...), "--format", "json", "--output", meta, what)); err != nil {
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
	r, err := scan.ParseReport(f)
	if err != nil {
		return rep, err
	}
	rep.Meta, rep.Checks = r.Metadata, []scan.Result{}
	for i := range rep.Meta.ImageConfig.History { // Build arguments can have passwords. They stay on the server.
		h := &rep.Meta.ImageConfig.History[i]
		h.CreatedBy = common.CutText(scan.HideValues(h.CreatedBy), 4000)
	}
	for _, x := range r.Results {
		x.Misconfs = slices.DeleteFunc(x.Misconfs, func(m scan.Misconf) bool { return m.Status != "" && m.Status != "FAIL" })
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
	var doc, meta, image scan.RawObject
	var props []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	err := json.Unmarshal(b, &doc)
	if err == nil {
		err = errors.Join(scan.Decode(doc, "metadata", &meta), scan.Decode(meta, "component", &image), scan.Decode(image, "properties", &props))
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
	err = errors.Join(scan.Encode(image, "properties", props), scan.Encode(meta, "component", image), scan.Encode(doc, "metadata", meta))
	if err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// tools returns the folder with Trivy and Syft. It tries only one time in each run.
func (g *Agent) tools(ctx context.Context) (string, error) {
	if g.Bin == "" && g.BinErr == nil {
		g.Bin, g.BinErr = g.loadTools(ctx)
	}
	return g.Bin, g.BinErr
}

// loadTools loads the scanners from Bilgewatch if they are not there.
func (g *Agent) loadTools(ctx context.Context) (string, error) {
	if g.Spool != "" {
		return "", nil // They are a part of the image.
	}
	dir := g.path("bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, t := range [][2]string{{"trivy", TrivyHash}, {"syft", SyftHash}} {
		name, want := t[0], t[1]
		if len(want) != 64 {
			return "", errors.New("this build of the agent cannot read images")
		}
		file := filepath.Join(dir, name)
		if h, err := FileHash(file); err == nil && h == want {
			continue
		}
		log.Printf("load %s from %s", name, g.URL)
		if err := g.load(ctx, "/agent/"+name+"?sha256="+want, file+".part"); err != nil {
			return "", err
		}
		h, err := FileHash(file + ".part")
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

func FileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

func (g *Agent) load(ctx context.Context, path, file string) error {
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

func (g *Agent) Post(ctx context.Context, path string, body []byte, hdr ...string) error {
	if g.Spool != "" {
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
func (g *Agent) call(ctx context.Context, method, path string, body []byte, hdr []string) (*http.Response, error) {
	var last error
	for i := range 4 {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(g.Pause << i):
			}
		}
		r, err := http.NewRequestWithContext(ctx, method, g.URL+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+g.Token)
		for j := 0; j < len(hdr); j += 2 {
			r.Header.Set(hdr[j], hdr[j+1])
		}
		w, err := g.HTTP.Do(r)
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
		last = refused{w.StatusCode, fmt.Sprintf("%s answers with %d: %s", g.URL, w.StatusCode, msg)}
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
	g := &Agent{Run: scan.Runner{DockerHost: "unix://" + dockerSock}, Root: "/", Docker: dockerSock, Pause: time.Second}
	return g.show(ctx, out)
}

func (g *Agent) show(ctx context.Context, out io.Writer) error {
	g.lookForPrograms()
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "The agent sends:\n  Host name: %s\n  Kernel: %s\n", rep.Hostname, rep.Kernel)
	for n, b := range rep.Files {
		fmt.Fprintf(out, "  File: /%s (%d bytes)\n", n, len(b))
	}
	if !rep.HasPackages() {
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
	if rep.HasPackages() {
		fmt.Fprintf(out, "  The names and paths of possible backdoors: %d\n", len(rep.Signs))
	}
	if rep.Services != nil {
		fmt.Fprintf(out, "  Services with a port: %d\n", len(rep.Services))
	}
	if r := rep.Restarts; r != nil {
		fmt.Fprintf(out, "  Services that still use an old version after an update: %d\n", len(r.Old))
		if len(r.Unknown) > 0 {
			fmt.Fprintf(out, "    Not examined: %s\n", strings.Join(r.Unknown, ", "))
		}
	} else if rep.HasPackages() {
		fmt.Fprintln(out, "  Services that still use an old version after an update: not examined")
	}
	if h := rep.Hardening; h != nil {
		fmt.Fprintf(out, "  Settings of SSH and the kernel that make an attack easier: %d\n", len(h.SSH)+len(h.Kernel))
		if h.SSH == nil {
			fmt.Fprintf(out, "    The settings of SSH are not examined. The agent must not read: %s\n", strings.Join(h.Unread, ", "))
		}
		if h.Kernel == nil {
			fmt.Fprintln(out, "    The settings of the kernel are not examined.")
		}
	}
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

var (
	KernelSource = regexp.MustCompile(`^(linux|kernel)(-headers|-hwe.*|-signed.*|-latest|-\d.*)?$`)
)
