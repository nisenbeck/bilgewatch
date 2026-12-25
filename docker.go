package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ---- Read-only socket proxy ----

// Only these calls pass. Trivy needs inspect, history and export of images.
// "signs" is not a call of Docker: the proxy answers it itself (see backdoors.go). The inventory needs the image list, the container list, the container configuration, the new programs in containers and
// the volumes.
var proxyAllowed = regexp.MustCompile(`^(/v[0-9.]+)?/(_ping|version|signs|volumes|system/df|images/json|containers/json|containers/[A-Za-z0-9][A-Za-z0-9_.-]*/(json|changes)|images/get|images/[A-Za-z0-9._:/@-]+/(json|get|history))$`)

func proxyPermits(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.EscapedPath()
	return !strings.Contains(p, "..") && !strings.Contains(p, "//") && proxyAllowed.MatchString(p)
}

func runSocketProxy(ctx context.Context, upstream, listen, hostRoot string, mode os.FileMode) error {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", "docker"
			// No protocol upgrade: it could open a raw stream to the daemon.
			pr.Out.Header.Del("Upgrade")
			pr.Out.Header.Del("Connection")
		},
		Transport:     unixTransport(upstream),
		FlushInterval: -1,
	}
	// One client for all calls. A client for each call keeps its connection open and never uses it again.
	daemon := NewDocker("unix://" + upstream)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !proxyPermits(r) {
			log.Printf("denied: %s %q", r.Method, r.URL.Path)
			http.Error(w, `{"message":"bilgewatch socket proxy: call not permitted"}`, http.StatusForbidden)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/signs") {
			serveSigns(w, r, hostRoot)
			return
		}
		if _, p, ok := strings.Cut(r.URL.Path, "/containers/"); ok {
			if id, ok := strings.CutSuffix(p, "/changes"); ok {
				servePrograms(w, r, daemon, id)
				return
			}
			serveContainers(w, r, daemon, p == "json")
			return
		}
		if p := r.URL.Path; strings.HasSuffix(p, "/volumes") || strings.HasSuffix(p, "/system/df") {
			serveVolumes(w, r, daemon, strings.HasSuffix(p, "/df"))
			return
		}
		rp.ServeHTTP(w, r)
	})
	if err := os.Remove(listen); err != nil && !os.IsNotExist(err) {
		return err
	}
	l, err := net.Listen("unix", listen)
	if err != nil {
		return err
	}
	if err := os.Chmod(listen, mode); err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	log.Printf("read-only socket proxy listens on %s", listen)
	if err := srv.Serve(l); err != http.ErrServerClosed {
		return err
	}
	return nil
}

// serveContainers sends container data only with the fields that this program knows.
// Environment variables, other labels and commands can contain secrets and stay in the proxy.
func serveContainers(w http.ResponseWriter, r *http.Request, d *Docker, list bool) {
	var v any = &containerInspect{}
	if list {
		v = &[]dockerContainer{}
	}
	if err := d.get(r.Context(), r.URL.Path, r.URL.Query(), v); errors.Is(err, errNotFound) {
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
		return
	} else if err != nil {
		log.Printf("containers: %v", err)
		http.Error(w, `{"message":"the Docker call failed"}`, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func unixTransport(path string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}
}

// ---- Small Docker API client ----

var errNotFound = errors.New("not found")

type Docker struct {
	base string
	cl   *http.Client
}

func NewDocker(host string) *Docker {
	if p, ok := strings.CutPrefix(host, "unix://"); ok {
		return &Docker{"http://docker", &http.Client{Transport: unixTransport(p), Timeout: 30 * time.Second}}
	}
	return &Docker{"http://" + strings.TrimPrefix(host, "tcp://"), &http.Client{Timeout: 30 * time.Second}}
}

func (d *Docker) get(ctx context.Context, path string, q url.Values, out any) error {
	u := d.base + path
	if q != nil {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	r, err := d.cl.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode == 404 {
		return fmt.Errorf("docker API %s: %w", path, errNotFound)
	}
	if r.StatusCode != 200 {
		return fmt.Errorf("docker API %s: %s", path, r.Status)
	}
	if out == nil {
		return nil
	}
	if l, ok := out.(*fileChanges); ok {
		return l.read(r.Body)
	}
	return json.NewDecoder(r.Body).Decode(out)
}

func (d *Docker) Ping(ctx context.Context) error { return d.get(ctx, "/_ping", nil, nil) }

type dockerImage struct {
	ID       string `json:"Id"`
	Created  int64
	RepoTags []string
	Size     int64
	Labels   composeLabels
}

type imageInspect struct {
	RepoDigests []string
	Created     string
	Metadata    struct{ LastTagTime string }
}

type dockerContainer struct {
	ID             string `json:"Id"`
	Names          []string
	Image, ImageID string
	State          string
	Labels         composeLabels // Of all labels, only these pass the socket proxy.
}

type composeLabels struct {
	Project string `json:"com.docker.compose.project"`
	Service string `json:"com.docker.compose.service"`
	Workdir string `json:"com.docker.compose.project.working_dir"`
}

// compose returns the labels only if Compose made the container. A container also gets the labels
// of its image. These can come from a build on a different computer, or from an attacker who wants
// a command to run in a directory of his choice.
func (c dockerContainer) compose(image composeLabels) composeLabels {
	if c.Labels.Workdir == "" || c.Labels.Workdir == image.Workdir {
		return composeLabels{}
	}
	return c.Labels
}

type containerRef struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Exposed bool   `json:"exposed"`
}

type containerTarget struct {
	Name, Hash, ImageName string
	Running, Exposed      bool

	Project, Service, Workdir string
	// Wanted is the image name if this name now points to a different image:
	// somebody pulled or built it, but the container still uses the old one.
	Wanted  string
	Inspect containerInspect

	Programs *containerPrograms `json:",omitempty"` // Empty if the agent did not look into the container.
}

type inventory struct {
	Images     []imageTarget
	Containers []containerTarget
	// Images without a tag and without a container. They are often old builds.
	Dangling     int
	DanglingSize int64
	Volumes      *unusedVolumes `json:",omitempty"` // Empty if the agent is too old, or if Docker does not tell it.
}

type imageTarget struct {
	Name, ImageID string
	Created, Size int64
	Containers    []containerRef
	Info          imageInspect // Only in the report of an agent.
}

func (d *Docker) Inventory(ctx context.Context) (*inventory, error) {
	var imgs []dockerImage
	var cons []dockerContainer
	if err := d.get(ctx, "/images/json", nil, &imgs); err != nil {
		return nil, err
	}
	if err := d.get(ctx, "/containers/json", url.Values{"all": {"1"}}, &cons); err != nil {
		return nil, err
	}
	exposed, imageLabels := map[string]bool{}, map[string]composeLabels{}
	for _, im := range imgs {
		imageLabels[im.ID] = im.Labels
	}
	inv, wanted := &inventory{}, make([]string, 0, len(cons))
	var kept []dockerContainer
	for _, c := range cons {
		x, err := d.Inspect(ctx, c.ID)
		if errors.Is(err, errNotFound) {
			continue // The container stopped and was removed after the list call.
		} else if err != nil {
			return nil, err // An incomplete list would mark containers as removed.
		}
		exposed[c.ID] = len(x.publicPorts()) > 0 || x.HostConfig.NetworkMode == "host"
		var l composeLabels
		if im, ok := imageLabels[c.ImageID]; ok { // Without the image, nobody can tell who set the labels.
			l = c.compose(im)
		}
		inv.Containers = append(inv.Containers, containerTarget{Name: c.name(), Hash: x.hash(), ImageName: c.Image, Running: c.State == "running", Exposed: exposed[c.ID],
			Project: l.Project, Service: l.Service, Workdir: l.Workdir, Inspect: x})
		kept, wanted = append(kept, c), append(wanted, x.Config.Image)
	}
	for _, im := range imgs {
		if !slices.ContainsFunc(im.RepoTags, func(t string) bool { return t != "" && t != "<none>:<none>" }) &&
			!slices.ContainsFunc(cons, func(c dockerContainer) bool { return c.ImageID == im.ID }) {
			inv.Dangling++
			inv.DanglingSize += im.Size
		}
	}
	inv.Images = buildInventory(imgs, cons, exposed)
	for i, c := range kept {
		inv.Containers[i].connect(c, wanted[i], inv.Images)
	}
	return inv, nil
}

// connect finds the image that the container uses, and tells if its name now points to a newer image.
func (t *containerTarget) connect(c dockerContainer, wanted string, imgs []imageTarget) {
	// The names "redis:7" and "docker.io/library/redis:7" are the same image.
	same := func(name string) bool { return !strings.Contains(wanted, "@") && parseName(name) == parseName(wanted) }
	found := false
	for _, im := range imgs {
		if im.ImageID == c.ImageID {
			if !found || same(im.Name) {
				t.ImageName, found = im.Name, true
			}
		} else if same(im.Name) && (t.Running || t.Project != "") {
			t.Wanted = im.Name // An old stopped container without a project is not interesting.
		}
	}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	return id[:min(12, len(id))]
}

// withTag adds ":latest" to a reference that has no tag.
func withTag(ref string) string {
	if strings.Contains(ref, "@") || strings.Contains(ref[strings.LastIndex(ref, "/")+1:], ":") {
		return ref
	}
	return ref + ":latest"
}

func (c dockerContainer) name() string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return shortID(c.ID)
}

func buildInventory(imgs []dockerImage, cons []dockerContainer, exposed map[string]bool) []imageTarget {
	byImage := map[string][]dockerContainer{}
	for _, c := range cons {
		byImage[c.ImageID] = append(byImage[c.ImageID], c)
	}
	var out []imageTarget
	for _, im := range imgs {
		var tags []string
		for _, t := range im.RepoTags {
			if t != "" && t != "<none>:<none>" {
				tags = append(tags, t)
			}
		}
		used := byImage[im.ID]
		if len(tags) == 0 {
			// Dangling images are only relevant when a container uses them.
			if len(used) == 0 {
				continue
			}
			tags = []string{"untagged:" + shortID(im.ID)}
		}
		start := len(out)
		for _, t := range tags {
			out = append(out, imageTarget{Name: t, ImageID: im.ID, Created: im.Created, Size: im.Size, Containers: []containerRef{}})
		}
		for _, c := range used {
			ref, exact := containerRef{c.name(), c.State, exposed[c.ID]}, false
			for i := start; i < len(out); i++ {
				if out[i].Name == withTag(c.Image) {
					out[i].Containers, exact = append(out[i].Containers, ref), true
				}
			}
			for i := start; i < len(out) && !exact; i++ {
				out[i].Containers = append(out[i].Containers, ref)
			}
		}
	}
	return out
}
