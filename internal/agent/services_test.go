package agent

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/common"
)

func TestJoinServices(t *testing.T) {
	all, local := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("127.0.0.1")
	groups := map[uint64]string{1: "system.slice/ssh.service", 2: "user.slice/user-1000.slice/session-3.scope", 3: "system.slice/docker.service",
		4: "system.slice/docker-0123456789ab.scope", 5: "system.slice/system-postgresql.slice/postgresql@16-main.service", 6: "machine.slice/libpod-1.scope"}
	got := joinServices([]socket{
		{"tcp", 22, all, 1}, {"tcp", 22, netip.MustParseAddr("::1"), 1}, // One service with two addresses
		{"tcp", 8000, all, 2}, {"tcp", 40001, local, 2}, // Programs of a user
		{"tcp", 443, all, 3}, {"tcp", 2375, all, 3}, // A port of a container, and Docker itself
		{"tcp", 9100, all, 4}, {"tcp", 9101, local, 4}, {"tcp", 9200, all, 6},
		{"tcp", 5432, local, 5}, {"udp", 40000, all, 1}, {"udp", 53, netip.MustParseAddr("192.0.2.1"), 99},
	}, groups)
	want := []Service{{"tcp", 22, true, "ssh.service", ""}, {"udp", 53, true, "", ""}, {"tcp", 2375, true, "docker.service", ""}, {"tcp", 8000, true, "", ""},
		{"tcp", 9100, true, inContainer, ""}, {"tcp", 9200, true, inContainer, ""}, {"tcp", 5432, false, "postgresql@16-main.service", ""}}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	var many []socket
	for i := range 700 {
		many = append(many, socket{"tcp", i + 1, local, 1})
	}
	if got := joinServices(append(many, socket{"tcp", 60000, all, 1}), groups); len(got) != maxServices || got[0].Port != 60000 {
		t.Error("the open port must stay:", len(got), got[0])
	}
}

func TestParseSocket(t *testing.T) {
	b := make([]byte, 72)
	b[0] = 10 // AF_INET6
	binary.BigEndian.PutUint16(b[4:], 22)
	copy(b[8:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1})
	if _, err := parseSocket(b); err == nil {
		t.Error("without a control group, the service is not known")
	}
	attr := make([]byte, 8+12)
	binary.NativeEndian.PutUint16(attr, 5) // An attribute with one byte, then the space up to the next one
	binary.NativeEndian.PutUint16(attr[8:], 12)
	binary.NativeEndian.PutUint16(attr[10:], 21)
	binary.NativeEndian.PutUint64(attr[12:], 77)
	s, err := parseSocket(append(b, attr...))
	if err != nil || s.port != 22 || !s.addr.IsLoopback() || s.cgroup != 77 {
		t.Errorf("%+v %v", s, err)
	}
	for n := range 92 { // A short answer must not stop the program.
		parseSocket(append(b, attr...)[:n])
	}
}

func TestUnitOwners(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "var/lib/dpkg/info")
	os.MkdirAll(info, 0o700)
	for name, files := range map[string]string{
		"openssh-server.list": "/usr/lib/systemd/system/ssh.service", "nginx-common.list": "/lib/systemd/system/nginx.service", "old:amd64.list": "/etc/init.d/old",
		"postgresql-common.list": "/lib/systemd/system/postgresql@.service", "postgresql-16.list": "/usr/lib/postgresql/16/bin/postgres", "openvpn.list": "/lib/systemd/system/openvpn@.service",
	} {
		os.WriteFile(filepath.Join(info, name), []byte("/.\n"+files+"\n"), 0o600)
	}
	want := map[string]string{"ssh.service": "openssh-server", "nginx.service": "nginx-common", "old.service": "old", "postgresql@16-main.service": "postgresql-16",
		"postgresql@15-main.service": "postgresql-common", "openvpn@home.service": "openvpn", "own.service": ""}
	units := []string{}
	for u := range want {
		units = append(units, u)
	}
	got := unitOwners(root, units)
	for u, p := range want {
		if got[u] != p {
			t.Errorf("%s: %q, want %q", u, got[u], p)
		}
	}
}

// The real kernel: this program opens a port, and the list has it.
func TestOpenSockets(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	socks, err := openSockets()
	if err != nil {
		t.Skip(err) // An old kernel
	}
	port := l.Addr().(*net.TCPAddr).Port
	if !slices.ContainsFunc(socks, func(s socket) bool { return s.proto == "tcp" && s.port == port && s.addr.IsLoopback() }) {
		t.Errorf("the port %d is not in %+v", port, socks)
	}
}

func TestLocalServices(t *testing.T) {
	g := &Agent{Spool: t.TempDir(), Root: t.TempDir(), Ports: filepath.Join(t.TempDir(), "s")}
	if s := g.services(t.Context()); s != nil {
		t.Error("without the container, the services are not examined:", s)
	}
	// After a short problem, the last result stays.
	g.State.Services, g.State.ServicesAt = []Service{{"tcp", 22, true, "ssh.service", "openssh-server"}}, common.Now()-3600
	if s := g.services(t.Context()); len(s) != 1 {
		t.Error("the last result is gone:", s)
	}
	g.State.ServicesAt = time.Now().Add(-maxAge - time.Hour).Unix()
	if s := g.services(t.Context()); s != nil {
		t.Error("the result is too old:", s)
	}
}

func TestServicesInReport(t *testing.T) {
	good := Service{"tcp", 22, true, "ssh.service", "openssh-server"}
	if err := checkServices([]Service{good, {"udp", 53, false, "", ""}}); err != nil {
		t.Error(err)
	}
	for _, bad := range []Service{{Proto: "x", Port: 1}, {Proto: "tcp"}, {Proto: "tcp", Port: 70000}, {Proto: "tcp", Port: 1, Unit: "a b"}, {Proto: "tcp", Port: 1, Package: "-x"}, {Proto: "tcp", Port: 1, Unit: strings.Repeat("a", 300)}} {
		if checkServices([]Service{bad}) == nil {
			t.Errorf("%+v is valid", bad)
		}
	}
	if checkServices(make([]Service, maxServices+1)) == nil {
		t.Error("no limit")
	}
	// An old agent sends no field. This is not the same as no services.
	for text, examined := range map[string]bool{`{}`: false, `{"services":[]}`: true} {
		var r Report
		if err := json.Unmarshal([]byte(text), &r); err != nil || (r.Services != nil) != examined {
			t.Error(text, r.Services, err)
		}
		if b, err := json.Marshal(r); err != nil || strings.Contains(string(b), "services") != examined {
			t.Error(string(b), err)
		}
	}
}
