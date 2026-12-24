package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The ingest is a separate container. It is the only part of Bilgewatch that computers without the SSO
// can reach. It has no database, no Docker and no logins. It examines each package list and puts it into
// a folder. Bilgewatch reads the folder and does not trust it. In the other direction, Bilgewatch writes
// one file with the hashes of the tokens, and the ingest can only read this file.

//go:embed agent.sh
var agentScript []byte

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
	Files    map[string][]byte `json:"files,omitempty"`
}

// agentFiles are the only files that a report can have, with their maximum size.
var agentFiles = map[string]int64{"etc/os-release": 64 << 10, "etc/debian_version": 1 << 10, "var/lib/dpkg/status": 32 << 20}

const (
	maxUpload      = 8 << 20
	reportInterval = 5 * time.Minute
)

var (
	agentSecret = regexp.MustCompile(`^[0-9A-Za-z]{26,64}$`)
	agentToken  = regexp.MustCompile(`^Bearer ([0-9a-f]{64})$`)
	notPlain    = regexp.MustCompile(`[^A-Za-z0-9._+~-]+`)
)

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

type ingest struct {
	in, auth string
	slots    chan struct{}
	mu       sync.Mutex
	busy     map[string]bool
	last     map[string]time.Time
}

func newIngest(in, auth string) *ingest {
	return &ingest{in: in, auth: auth, slots: make(chan struct{}, 3), busy: map[string]bool{}, last: map[string]time.Time{}}
}

func runIngest(ctx context.Context, listen, in, auth string) error {
	srv := &http.Server{Addr: listen, Handler: newIngest(in, auth).routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 6 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	go func() { <-ctx.Done(); srv.Close() }()
	log.Printf("agent ingest listens on %s", listen)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (g *ingest) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	m.HandleFunc("GET /agent.sh", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(agentScript)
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
				log.Printf("%s from %s: %s", r.URL.Path, clientIP(r), he.msg)
			}
			w.Header().Set("Connection", "close") // Do not read the rest of the request.
			http.Error(w, he.msg, he.code)
		}
	}
	m.HandleFunc("POST /v1/enroll", answer(g.enroll))
	m.HandleFunc("POST /v1/report", answer(g.report))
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
		return g.accept(w, r, name, agentReport{Code: hash, Token: hashOf(token[1])})
	}
	return httpError{401, "the code is not valid or too old"}
}

func (g *ingest) report(w http.ResponseWriter, r *http.Request) error {
	auth, err := g.readAuth()
	if err != nil {
		return err
	}
	token := agentToken.FindStringSubmatch(r.Header.Get("Authorization"))
	if token == nil {
		return httpError{401, "not permitted"}
	}
	hash := hashOf(token[1])
	for _, h := range auth.Hosts {
		if h.Token != hash {
			continue
		}
		if ip := clientIP(r); h.IP != "" && !sameAddress(h.IP, ip) {
			if err := g.write(fmt.Sprintf("refused-%d.json", h.ID), agentReport{Token: hash, IP: ip}); err != nil {
				return err
			}
			return httpError{403, "this host has a new address. Permit the address in Bilgewatch"}
		}
		return g.accept(w, r, fmt.Sprintf("report-%d.json", h.ID), agentReport{Token: hash})
	}
	return httpError{401, "this host is not registered"}
}

// accept reads the package list and writes it to the folder. Only one upload for each name runs at a time.
func (g *ingest) accept(w http.ResponseWriter, r *http.Request, name string, rep agentReport) error {
	g.mu.Lock()
	if g.busy[name] || time.Since(g.last[name]) < reportInterval {
		g.mu.Unlock()
		return httpError{429, "wait 5 minutes before the next report"}
	}
	g.busy[name] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.busy, name); g.mu.Unlock() }()
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return httpError{503, "other hosts send their reports now, try again"}
	}
	if free, ok := freeSpace(g.in); ok && free < minFree {
		return httpError{503, "the disk of the Bilgewatch server is almost full"}
	}
	files, err := readList(http.MaxBytesReader(w, r.Body, maxUpload))
	if err != nil {
		return httpError{400, "the package list is not valid: " + err.Error()}
	}
	rep.Files, rep.IP = files, clientIP(r)
	rep.Hostname, rep.Kernel = plain(r.Header.Get("X-Agent-Hostname")), plain(r.Header.Get("X-Agent-Kernel"))
	if err := g.write(name, rep); err != nil {
		return err
	}
	g.mu.Lock()
	g.last[name] = time.Now()
	g.mu.Unlock()
	return nil
}

func (g *ingest) write(name string, rep agentReport) error {
	return writePrivate(filepath.Join(g.in, name), rep)
}

// readList takes the known files from an archive. A different name or type is an error.
func readList(src io.Reader) (map[string][]byte, error) {
	z, err := gzip.NewReader(src)
	if err != nil {
		return nil, err
	}
	total := int64(1 << 20) // For the headers.
	for _, n := range agentFiles {
		total += n
	}
	t, out := tar.NewReader(io.LimitReader(z, total)), map[string][]byte{}
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		limit, known := agentFiles[h.Name]
		if _, twice := out[h.Name]; !known || twice || h.Typeflag != tar.TypeReg || h.Size > limit {
			return nil, fmt.Errorf("the entry %.60q is not permitted", h.Name)
		}
		if out[h.Name], err = io.ReadAll(t); err != nil {
			return nil, err
		}
	}
	return out, checkFiles(out)
}

func checkFiles(files map[string][]byte) error {
	for n, b := range files {
		if limit, ok := agentFiles[n]; !ok || int64(len(b)) > limit {
			return fmt.Errorf("the file %.60q is not permitted", n)
		}
	}
	if len(files["etc/os-release"]) == 0 || len(files["var/lib/dpkg/status"]) == 0 {
		return errors.New("a file is missing")
	}
	return nil
}

func plain(s string) string {
	s = notPlain.ReplaceAllString(s, "-")
	return s[:min(len(s), 64)]
}

// clientIP uses the header of nginx. Only nginx can reach the port, and local programs on the server.
func clientIP(r *http.Request) string {
	s := strings.TrimSpace(r.Header.Get("X-Real-IP"))
	if s == "" {
		s, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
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
