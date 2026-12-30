package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"regexp"
	"strings"
	"time"

	"bilgewatch/internal/docker"
)

// ---- Read-only socket proxy ----

// Only these calls pass. Trivy needs inspect, history and export of images.
// "signs" is not a call of Docker: the proxy answers it itself (see backdoors.go). The inventory needs the image list, the container list, the container configuration, the new programs in containers and
// the volumes.
var proxyAllowed = regexp.MustCompile(`^(/v[0-9.]+)?/(_ping|version|signs|ssh|volumes|system/df|images/json|containers/json|containers/[A-Za-z0-9][A-Za-z0-9_.-]*/(json|changes)|images/get|images/[A-Za-z0-9._:/@-]+/(json|get|history))$`)

func proxyPermits(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.EscapedPath()
	return !strings.Contains(p, "..") && !strings.Contains(p, "//") && proxyAllowed.MatchString(p)
}

func RunProxy(ctx context.Context, upstream, listen, hostRoot string, mode os.FileMode) error {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", "docker"
			// No protocol upgrade: it could open a raw stream to the daemon.
			pr.Out.Header.Del("Upgrade")
			pr.Out.Header.Del("Connection")
		},
		Transport:     docker.UnixTransport(upstream),
		FlushInterval: -1,
	}
	// One client for all calls. A client for each call keeps its connection open and never uses it again.
	daemon := docker.New("unix://" + upstream)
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
		if strings.HasSuffix(r.URL.Path, "/ssh") {
			serveSSH(w, hostRoot)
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
func serveContainers(w http.ResponseWriter, r *http.Request, d *docker.Client, list bool) {
	var v any = &docker.Container{}
	if list {
		v = &[]docker.ListedContainer{}
	}
	if err := d.Get(r.Context(), r.URL.Path, r.URL.Query(), v); errors.Is(err, docker.ErrNotFound) {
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
