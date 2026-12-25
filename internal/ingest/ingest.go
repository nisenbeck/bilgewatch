// Package ingest accepts the reports of the agents. Each computer that can reach the address of the agents can call it.
// For this reason, it runs in its own container without access to the database and to Docker.
package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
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

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/scan"
)

// The ingest is a separate container with its own port. Other computers can reach it, but not the web interface.
// It has no database, no Docker and no logins. It examines each package list and puts it into
// a folder. Bilgewatch reads the folder and does not trust it. In the other direction, Bilgewatch writes
// one file with the hashes of the tokens, and the ingest can only read this file.

type AuthFile struct {
	Codes []AuthCode `json:"codes"`
	Hosts []AuthHost `json:"hosts"`
}

type AuthCode struct {
	Hash  string `json:"hash"`
	Until int64  `json:"until"`
}

type AuthHost struct {
	ID    int64  `json:"id"`
	Token string `json:"token"`
	IP    string `json:"ip"` // Empty: each address is permitted.
}

const (
	MaxUpload = 16 << 20 // Compressed
)

const (
	MaxReport = 64 << 20
)

const (
	reportInterval = 5 * time.Minute
)

var (
	agentToken = regexp.MustCompile(`^Bearer ([0-9a-f]{64})$`)
)

type Server struct {
	in, auth string
	Programs string
	slots    chan struct{}
	mu       sync.Mutex
	busy     map[string]bool
	Last     map[string]time.Time
}

func New(in, auth string) *Server {
	return &Server{in: in, auth: auth, Programs: "/usr/local/bin", slots: make(chan struct{}, 2), busy: map[string]bool{}, Last: map[string]time.Time{}}
}

func Run(ctx context.Context, listen, in, auth string) error {
	srv := &http.Server{Addr: listen, Handler: New(in, auth).Routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 20 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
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

func (g *Server) Routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	// The agent is this same program. The command for the installation has its checksum.
	m.HandleFunc("GET /agent/bilgewatch-agent", func(w http.ResponseWriter, r *http.Request) { serveProgram(w, r, "/proc/self/exe") })
	m.HandleFunc("GET /agent/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		want := map[string]string{"trivy": agent.TrivyHash, "syft": agent.SyftHash}[name]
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
		serveProgram(w, r, filepath.Join(g.Programs, name))
	})
	answer := func(f func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			err := f(w, r)
			var he common.HTTPError
			switch {
			case err == nil:
				io.WriteString(w, "ok\n")
				return
			case !errors.As(err, &he):
				log.Printf("%s from %s: %v", r.URL.Path, clientIP(r), err)
				he = common.Fail(500, "internal error")
			case he.Code != 401: // Each scanner on the internet causes 401.
				log.Printf("%s from %s: %q", r.URL.Path, clientIP(r), he.Msg)
			}
			w.Header().Set("Connection", "close") // Do not read the rest of the request.
			http.Error(w, he.Msg, he.Code)
		}
	}
	m.HandleFunc("POST /v1/enroll", answer(g.enroll))
	m.HandleFunc("POST /v1/report", answer(g.report))
	m.HandleFunc("POST /v1/image", answer(g.image))
	return m
}

func (g *Server) readAuth() (f AuthFile, err error) {
	b, err := os.ReadFile(filepath.Join(g.auth, "auth.json"))
	if errors.Is(err, os.ErrNotExist) {
		return f, nil // Bilgewatch did not start yet.
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	return f, err
}

func (g *Server) enroll(w http.ResponseWriter, r *http.Request) error {
	auth, err := g.readAuth()
	if err != nil {
		return err
	}
	if clientIP(r) == "" {
		return errNoAddress
	}
	code, token := r.Header.Get("X-Enroll-Code"), agentToken.FindStringSubmatch(r.Header.Get("Authorization"))
	if token == nil || !agent.SecretFormat.MatchString(code) {
		return common.Fail(401, "not permitted")
	}
	// The comparison uses hashes, so its duration tells nothing about the code.
	hash := common.HashOf(code)
	for _, c := range auth.Codes {
		if c.Hash != hash || c.Until < common.Now() {
			continue
		}
		name := "enroll-" + hash + ".json"
		if _, err := os.Lstat(filepath.Join(g.in, name)); err == nil {
			return common.Fail(409, "this code is already in use")
		}
		return g.accept(w, r, name, name, func(b []byte) (any, error) {
			rep := agent.Report{}
			if err := json.Unmarshal(b, &rep); err != nil {
				return nil, err
			}
			rep.Code, rep.Token, rep.IP = hash, common.HashOf(token[1]), clientIP(r)
			return rep, rep.Check(false)
		})
	}
	return common.Fail(401, "the code is not valid or too old")
}

// known finds the host that has the token. If the address is not permitted, the host is known but there is an error.
func (g *Server) known(r *http.Request) (h AuthHost, hash string, err error) {
	auth, err := g.readAuth()
	if err != nil {
		return h, "", err
	}
	token := agentToken.FindStringSubmatch(r.Header.Get("Authorization"))
	if token == nil {
		return h, "", common.Fail(401, "not permitted")
	}
	if clientIP(r) == "" {
		return h, "", errNoAddress
	}
	hash = common.HashOf(token[1])
	i := slices.IndexFunc(auth.Hosts, func(h AuthHost) bool { return h.Token == hash })
	if i < 0 {
		return h, "", common.Fail(401, "this host is not registered")
	}
	h = auth.Hosts[i]
	if ip := clientIP(r); h.IP != "" && !sameAddress(h.IP, ip) {
		if err := g.write(fmt.Sprintf("refused-%d.json", h.ID), agent.Report{Token: hash, IP: ip}); err != nil {
			return h, "", err
		}
		return h, "", common.Fail(403, "this host has a new address. Permit the address in Bilgewatch")
	}
	return h, hash, nil
}

var errNoAddress = common.Fail(400, "nginx must send the address of the client in the header X-Real-IP")

func (g *Server) report(w http.ResponseWriter, r *http.Request) error {
	h, hash, err := g.known(r)
	if err != nil {
		return err
	}
	return g.accept(w, r, fmt.Sprintf("report-%d.json", h.ID), h.Token, func(b []byte) (any, error) {
		rep := agent.Report{}
		if err := json.Unmarshal(b, &rep); err != nil {
			return nil, err
		}
		rep.Code, rep.Token, rep.IP = "", hash, clientIP(r)
		return rep, rep.Check(false)
	})
}

func (g *Server) image(w http.ResponseWriter, r *http.Request) error {
	h, hash, err := g.known(r)
	if err != nil {
		return err
	}
	// Bilgewatch empties the folder each 3 seconds. A host must not fill it before that.
	if waiting, _ := filepath.Glob(filepath.Join(g.in, fmt.Sprintf("image-%d-*.json", h.ID))); len(waiting) >= 20 {
		return common.Fail(503, "Bilgewatch did not read the last images yet, try again")
	}
	// Each upload gets its own name.
	return g.accept(w, r, fmt.Sprintf("image-%d-%s.json", h.ID, rand.Text()), h.Token, func(b []byte) (any, error) {
		rep := agent.ImageReport{}
		if err := json.Unmarshal(b, &rep); err != nil {
			return nil, err
		}
		rep.Token = hash
		return rep, rep.Check()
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
func (g *Server) accept(w http.ResponseWriter, r *http.Request, name, sender string, parse func([]byte) (any, error)) error {
	g.mu.Lock()
	for n, t := range g.Last {
		if time.Since(t) > reportInterval {
			delete(g.Last, n)
		}
	}
	if g.busy[sender] {
		g.mu.Unlock()
		return common.Fail(429, "an upload of this host already runs")
	}
	if _, soon := g.Last[name]; soon {
		g.mu.Unlock()
		return common.Fail(429, "wait 5 minutes before the next report")
	}
	g.busy[sender] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.busy, sender); g.mu.Unlock() }()
	if free, ok := scan.FreeSpace(g.in); ok && free < scan.MinFree {
		return common.Fail(503, "the disk of the Bilgewatch server is almost full")
	}
	// First read all from the network. A slow connection must not hold a place in the queue.
	packed, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxUpload))
	if err != nil {
		return common.Fail(400, "the upload is too large or not complete")
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	case <-time.After(time.Minute):
		return common.Fail(503, "other hosts send their reports now, try again")
	}
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return common.Fail(400, "the report is not valid")
	}
	b, err := io.ReadAll(io.LimitReader(z, MaxReport+1))
	if err != nil || len(b) > MaxReport {
		return common.Fail(400, "the report is damaged or too large")
	}
	rep, err := parse(b)
	if err != nil {
		return common.Fail(400, "the report is not valid: "+common.CutText(err.Error(), 200))
	}
	if err := g.write(name, rep); err != nil {
		return err
	}
	if !strings.HasPrefix(name, "image-") { // An image has a new name each time.
		g.mu.Lock()
		g.Last[name] = time.Now()
		g.mu.Unlock()
	}
	return nil
}

func (g *Server) write(name string, rep any) error {
	return common.WritePrivate(filepath.Join(g.in, name), rep)
}

// clientIP uses the header of nginx. Only nginx can reach the port, and local programs on the server.
// Without the header, all hosts would have the address of Docker, and the check of the address would do nothing.
func clientIP(r *http.Request) string {
	return ClientAddress(strings.TrimSpace(r.Header.Get("X-Real-IP")))
}

func ClientAddress(s string) string {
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
