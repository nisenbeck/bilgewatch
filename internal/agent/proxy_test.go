package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bilgewatch/internal/docker"
)

func TestProxyPermits(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/v1.52/images/json", true}, {"HEAD", "/_ping", true}, {"GET", "/images/sha256:ab/get", true},
		{"GET", "/v1.52/images/ghcr.io/a/b:1/json", true}, {"GET", "/containers/json?all=1", true},
		{"POST", "/images/create", false}, {"DELETE", "/images/x", false}, {"POST", "/containers/create", false},
		{"GET", "/containers/abc/json", true}, {"GET", "/containers/abc/changes", true}, {"GET", "/signs", true}, {"POST", "/signs", false}, {"GET", "/ssh", true}, {"POST", "/ssh", false}, {"GET", "/containers/abc/ssh", false}, {"GET", "/containers/abc/signs", false}, {"GET", "/containers/abc/archive?path=/etc/shadow", false}, {"HEAD", "/containers/abc/archive?path=/x", false}, {"GET", "/containers/abc/top", false}, {"GET", "/containers/abc/json/../logs", false}, {"GET", "/containers/abc/logs", false}, {"GET", "/info", false}, {"GET", "/volumes", true}, {"GET", "/v1.52/system/df", true}, {"GET", "/volumes/abc", false}, {"DELETE", "/volumes/abc", false}, {"POST", "/volumes/prune", false}, {"GET", "/secrets", false},
		{"GET", "/images/../containers/abc/json", false}, {"GET", "/images/%2e%2e/containers/x/json", false}, {"POST", "/v1.52/images/json", false},
	} {
		if got := proxyPermits(httptest.NewRequest(c.method, c.path, nil)); got != c.want {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
}

// Environment variables, labels and commands must not leave the proxy.
func TestProxyRemovesSecrets(t *testing.T) {
	d := t.TempDir()
	l, err := net.Listen("unix", d+"/up.sock")
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	up := &http.Server{ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/gone/json") {
			w.WriteHeader(404)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/containers/json") {
			w.Write([]byte(`[{"Id":"abc","Names":["/x"],"Image":"i","Command":"run --password=hunter2","Labels":{"k":"hunter2","com.docker.compose.project":"shop"}}]`))
			return
		}
		w.Write([]byte(`{"Id":"abc","Name":"/x","Args":["hunter2"],"Config":{"Image":"i","Env":["PW=hunter2"],"Labels":{"a":"hunter2"}},"HostConfig":{"NetworkMode":"host"}}`))
	})}
	go up.Serve(l)
	defer up.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go RunProxy(ctx, d+"/up.sock", d+"/ro.sock", "", 0o600)
	cl := http.Client{Transport: docker.UnixTransport(d + "/ro.sock")}
	for _, p := range []string{"/containers/json?all=1", "/v1.52/containers/abc/json"} {
		var r *http.Response
		for range 100 {
			if r, err = cl.Get("http://d" + p); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != 200 || strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), "abc") {
			t.Errorf("%s: %d %s", p, r.StatusCode, b)
		}
		if strings.HasSuffix(p, "all=1") && !strings.Contains(string(b), "shop") {
			t.Errorf("the project is not in the answer: %s", b)
		}
	}
	// The proxy must use its connection to Docker again, or it runs out of file descriptors.
	dc := docker.New("unix://" + d + "/ro.sock")
	for range 20 {
		if _, err := dc.Inspect(ctx, "abc"); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n > 3 {
		t.Errorf("%d connections to Docker", n)
	}
	if _, err := dc.Inspect(ctx, "gone"); !errors.Is(err, docker.ErrNotFound) {
		t.Error("a missing container must be an errNotFound:", err)
	}
}
