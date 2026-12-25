// Package docker reads images, containers and volumes from Docker or Podman. It cannot change anything.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func UnixTransport(path string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}
}

// ---- Small Docker API client ----

var ErrNotFound = errors.New("not found")

type Client struct {
	Base string
	HTTP *http.Client
}

func New(host string) *Client {
	if p, ok := strings.CutPrefix(host, "unix://"); ok {
		return &Client{"http://docker", &http.Client{Transport: UnixTransport(p), Timeout: 30 * time.Second}}
	}
	return &Client{"http://" + strings.TrimPrefix(host, "tcp://"), &http.Client{Timeout: 30 * time.Second}}
}

func (d *Client) Get(ctx context.Context, path string, q url.Values, out any) error {
	u := d.Base + path
	if q != nil {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	r, err := d.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode == 404 {
		return fmt.Errorf("docker API %s: %w", path, ErrNotFound)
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

func (d *Client) Ping(ctx context.Context) error { return d.Get(ctx, "/_ping", nil, nil) }

var (
	ValidName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,300}$`)
)

var (
	Port = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?/(tcp|udp|sctp)$`)
)
