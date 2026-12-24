package main

import (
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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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

// agentVersion changes if servers must get a new agent.
func agentVersion() string {
	return "1-" + trivyHash[:min(8, len(trivyHash))] + "-" + syftHash[:min(8, len(syftHash))]
}

const (
	agentUser   = "bilgewatch-agent"
	agentLib    = "/usr/local/lib/bilgewatch-agent"
	agentBinary = agentLib + "/bilgewatch-agent"
	agentEtc    = "/etc/bilgewatch-agent"
	agentUnit   = "/etc/systemd/system/bilgewatch-agent"
	agentSocket = "/run/bilgewatch-agent/docker.sock"
	dockerSock  = "/var/run/docker.sock"
	resend      = 20 * time.Hour
)

var errUnknownHost = errors.New("Bilgewatch refused this server")

type agent struct {
	app    *App // Only for the functions that start Trivy and Syft.
	url    string
	token  string
	root   string // "/", other in tests.
	docker string // The socket of Docker, only to see if it is there.
	cl     *http.Client
	state  agentState
	pause  time.Duration
	bin    string
	binErr error
}

type agentState struct {
	Report string           `json:"report"` // The hash of the last report.
	Sent   time.Time        `json:"sent"`
	Images map[string]int64 `json:"images"` // The time of the last upload.
	Failed map[string]string
}

func agentMain(ctx context.Context, args []string) error {
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch {
	case cmd == "show" && len(args) == 0:
		return showAgent(ctx, os.Stdout)
	case cmd == "install" && len(args) == 2:
		return installAgent(ctx, strings.TrimRight(args[0], "/"), args[1])
	case cmd == "update" && len(args) == 0:
		return updateAgent()
	case cmd == "uninstall" && len(args) == 0:
		return uninstallAgent()
	case cmd == "send" && len(args) == 0:
		g, err := newAgent(os.Getenv("BILGEWATCH_URL"), filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "token"), os.Getenv("STATE_DIRECTORY"))
		if err != nil {
			return err
		}
		return g.send(ctx)
	case cmd == "docker-proxy" && len(args) == 0:
		return runSocketProxy(ctx, dockerSock, agentSocket, 0o660)
	}
	return errors.New("use: bilgewatch-agent show | install <url> <code> | update | uninstall")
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
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	rep.Failed = g.state.Failed
	full, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if hash := hashOf(string(full)); hash != g.state.Report || time.Since(g.state.Sent) > resend {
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
		g.state.Report, g.state.Sent = hash, time.Now()
		if err := g.save(); err != nil {
			return err
		}
	}
	if rep.Inventory == nil {
		return nil // No Docker, or Docker does not answer. Keep the lists for the next time.
	}
	return g.sendImages(ctx, rep.Inventory)
}

func (g *agent) save() error { return writePrivate(g.path("state.json"), g.state) }

// collect reads the system. An error of Docker is part of the report and does not stop the agent.
func (g *agent) collect(ctx context.Context) (agentReport, error) {
	rep := agentReport{Hostname: hostname(), Kernel: runningKernel(), Version: agentVersion(), Files: map[string][]byte{}}
	for name, limit := range agentFiles {
		f, err := os.Open(filepath.Join(g.root, name))
		if errors.Is(err, os.ErrNotExist) {
			continue // checkFiles knows which files are necessary.
		} else if err != nil {
			return rep, err
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if err != nil {
			return rep, err
		}
		rep.Files[name] = b
	}
	if err := checkFiles(rep.Files); err != nil {
		return rep, fmt.Errorf("only Debian, Ubuntu and systems with dpkg are possible: %w", err)
	}
	if _, err := os.Stat(g.docker); err != nil {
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
	rep.Inventory = inv
	return rep, nil
}

func hostname() string { n, _ := os.Hostname(); return plain(n) }

func cutText(s string, n int) string { return strings.ToValidUTF8(s[:min(len(s), n)], "") }

// sendImages sends the contents of each image as a list of packages. The list of an image never changes,
// so the agent makes it only one time. It sends it again each day: Bilgewatch possibly lost it.
func (g *agent) sendImages(ctx context.Context, inv *inventory) error {
	todo, size := []string{}, map[string]int64{}
	for _, im := range inv.Images {
		if !slices.Contains(todo, im.ImageID) {
			todo = append(todo, im.ImageID)
		}
		size[im.ImageID] = im.Size
	}
	// Images with a container come first.
	used := map[string]bool{}
	for _, im := range inv.Images {
		used[im.ImageID] = used[im.ImageID] || len(im.Containers) > 0
	}
	slices.SortStableFunc(todo, func(a, b string) int { return cmp.Compare(b2i(used[b]), b2i(used[a])) })
	failed := map[string]string{}
	for _, id := range todo {
		if t := g.state.Images[id]; time.Since(time.Unix(t, 0)) < resend {
			continue
		}
		b, err := g.imageList(ctx, id, size[id])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			log.Printf("image %s: %v", id, err)
			failed[id] = cutText(err.Error(), 500)
			continue
		}
		if err := g.post(ctx, "/v1/image", b); err != nil {
			return fmt.Errorf("image %s: %w", id, err)
		}
		g.state.Images[id] = now()
		if err := g.save(); err != nil {
			return err
		}
	}
	for id := range g.state.Images {
		if !slices.Contains(todo, id) {
			delete(g.state.Images, id)
		}
	}
	keep := func(name string) bool { return slices.Contains(todo, "sha256:"+strings.TrimSuffix(name, ".json")) }
	for _, d := range []string{"images", "sbom"} {
		es, _ := os.ReadDir(g.path(d))
		for _, e := range es {
			if !keep(e.Name()) {
				os.RemoveAll(g.path(d, e.Name()))
			}
		}
	}
	g.state.Failed = failed
	if err := g.save(); err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d images have no list", len(failed))
	}
	return nil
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
	tools, err := g.tools(ctx)
	if err != nil {
		return nil, err
	}
	// A list from an older scanner is not good enough.
	if b, _ := os.ReadFile(g.path("tools.txt")); string(b) != agentVersion() {
		for _, d := range []string{"images", "sbom", "cache"} {
			if err := os.RemoveAll(g.path(d)); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(g.path(d), 0o700); err != nil {
				return nil, err
			}
		}
		if err := os.WriteFile(g.path("tools.txt"), []byte(agentVersion()), 0o600); err != nil {
			return nil, err
		}
	}
	file := g.path("images", strings.TrimPrefix(id, "sha256:")+".json")
	if b, err := os.ReadFile(file); err == nil {
		return b, nil
	}
	if free, ok := freeSpace(g.path()); ok {
		if need := size + size/5 + minFree; free < need {
			return nil, fmt.Errorf("not enough disk space: the agent needs approximately %d MB, but only %d MB are free", need>>20, free>>20)
		}
	}
	tmp, err := os.MkdirTemp(g.path("tmp"), "image-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	os.Setenv("PATH", tools)
	rep, err := g.app.listImage(ctx, tmp, id)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	return b, os.WriteFile(file, b, 0o600)
}

// listImage reads a local image. The format CycloneDX comes first: only then does Trivy load its database
// for Java if an image needs it. The second call takes the layers from the cache of the first one.
func (a *App) listImage(ctx context.Context, tmp, id string) (rep imageReport, err error) {
	rep.ImageID = id
	list, meta := filepath.Join(tmp, "list.json"), filepath.Join(tmp, "meta.json")
	args := []string{"image", "--image-src", "docker", "--quiet", "--disable-telemetry", "--skip-version-check", "--timeout", "30m"}
	if err := a.runTrivy(ctx, tmp, append(slices.Clone(args), "--format", "cyclonedx", "--output", list, id)); err != nil {
		return rep, err
	}
	if err := a.runTrivy(ctx, tmp, append(slices.Clone(args), "--format", "json", "--scanners", "", "--output", meta, id)); err != nil {
		return rep, err
	}
	if rep.List, err = os.ReadFile(list); err != nil {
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
	rep.Meta = r.Metadata
	for i := range rep.Meta.ImageConfig.History { // Build arguments can have passwords. They stay on the server.
		h := &rep.Meta.ImageConfig.History[i]
		h.CreatedBy = hideSecrets(h.CreatedBy)
	}
	programs, err := a.listPrograms(ctx, tmp, target{Kind: "image", ImageID: id}, id)
	if err != nil {
		return rep, err
	}
	rep.Programs, err = os.ReadFile(programs)
	return rep, err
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
		last = fmt.Errorf("%s answers with %d: %s", g.url, w.StatusCode, msg)
		if w.StatusCode == 401 {
			return nil, fmt.Errorf("%w (%s)", errUnknownHost, msg)
		}
		if w.StatusCode < 500 { // Also 429: the next run is in one hour.
			return nil, last
		}
	}
	return nil, last
}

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
	secret := make([]byte, 32)
	rand.Read(secret)
	g := &agent{app: &App{}, url: url, token: hex.EncodeToString(secret), root: "/", docker: "", cl: agentClient(), pause: 2 * time.Second}
	rep, err := g.collect(ctx)
	if err != nil {
		return err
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
	if err := command("getent", "passwd", agentUser); err != nil {
		if err := command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", agentUser); err != nil {
			return err
		}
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
	for _, d := range []string{agentEtc, agentLib, "/var/lib/bilgewatch-agent"} {
		err = errors.Join(err, os.RemoveAll(d))
	}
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
	if err := os.MkdirAll(agentLib, 0o755); err != nil {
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
	if err := errors.Join(err, w.Chmod(0o755), w.Close(), os.Chmod(agentLib, 0o755), os.Rename(agentBinary+".part", agentBinary)); err != nil {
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
