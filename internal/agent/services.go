package agent

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// This file finds the services of a server that wait for connections, and the packages they are from. The kernel gives the
// list to each user. It also tells the control group of a socket, and systemd makes one for each service. Thus nobody
// needs the rights of root, and the agent does not read the files or the arguments of a process.

const (
	maxServices = 500
	// The kernel gives higher UDP ports to programs that only ask, for example for a DNS name. They change all the time.
	firstRandomPort = 32768
	portsSocket     = "/run/host-ports/ports.sock"
	inContainer     = "container" // This is the unit of all sockets that a container opens in the network of the host.
)

type Service struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Open    bool   `json:"open"`              // The address is not only for this server. A firewall can still close the port.
	Unit    string `json:"unit,omitempty"`    // The service of systemd. Empty for a program in the session of a user.
	Package string `json:"package,omitempty"` // The package that contains the unit
}

var (
	unitName    = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]{0,200}$`)
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,100}$`)
	dockerScope = regexp.MustCompile(`^docker-[0-9a-f]{64}\.scope$`)
	postgresql  = regexp.MustCompile(`^postgresql@(\d+)-`)
	// These ports of docker.service are from Docker itself. It opens the others for the containers, and they have their own page.
	dockerPorts = []int{2375, 2376, 2377, 7946}
)

func checkServices(l []Service) error {
	if len(l) > maxServices {
		return errors.New("too many services")
	}
	for _, s := range l {
		if s.Proto != "tcp" && s.Proto != "udp" || s.Port < 1 || s.Port > 65535 || !unitName.MatchString(s.Unit) || s.Package != "" && !packageName.MatchString(s.Package) {
			return errors.New("a service is not valid")
		}
	}
	return nil
}

// socket is one entry of the kernel.
type socket struct {
	proto  string
	port   int
	addr   netip.Addr
	cgroup uint64
}

// openSockets asks the kernel for all sockets that wait for connections (TCP) or for packets of each sender (UDP).
func openSockets() (out []socket, err error) {
	const sockDiag, listen, closed = 4, 1 << 10, 1 << 7
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, sockDiag)
	if err != nil {
		return nil, fmt.Errorf("the kernel does not give the list of the ports: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 10}); err != nil {
		return nil, err
	}
	for _, q := range []struct {
		proto  string
		number byte
		states uint32
	}{{"tcp", syscall.IPPROTO_TCP, listen}, {"udp", syscall.IPPROTO_UDP, closed}} {
		for _, family := range []byte{syscall.AF_INET, syscall.AF_INET6} {
			l, err := askKernel(fd, family, q.number, q.states)
			if err != nil {
				return nil, err
			}
			for _, x := range l {
				x.proto = q.proto
				out = append(out, x)
			}
		}
	}
	return out, nil
}

func askKernel(fd int, family, protocol byte, states uint32) (out []socket, err error) {
	const byFamily = 20
	// struct nlmsghdr, then struct inet_diag_req_v2
	req, buf := make([]byte, 16+56), make([]byte, 64<<10)
	binary.NativeEndian.PutUint32(req, uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], byFamily)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	req[16], req[17] = family, protocol
	binary.NativeEndian.PutUint32(req[20:], states)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				// Without the part of the kernel for this protocol, the list is empty, and only this number tells it.
				if len(m.Data) >= 4 && int32(binary.NativeEndian.Uint32(m.Data)) < 0 {
					return nil, errors.New("the kernel cannot give the list of the ports")
				}
				return out, nil
			case syscall.NLMSG_ERROR:
				return nil, errors.New("the kernel refused to give the list of the ports")
			case byFamily:
				s, err := parseSocket(m.Data)
				if err != nil {
					return nil, err
				}
				out = append(out, s)
			}
		}
	}
}

// parseSocket reads struct inet_diag_msg and the attribute with the control group.
func parseSocket(b []byte) (s socket, err error) {
	const size, cgroupID = 72, 21
	if len(b) < size {
		return s, errors.New("an answer of the kernel is too short")
	}
	s.port = int(binary.BigEndian.Uint16(b[4:]))
	if b[0] == syscall.AF_INET {
		s.addr = netip.AddrFrom4([4]byte(b[8:12]))
	} else {
		s.addr = netip.AddrFrom16([16]byte(b[8:24])).Unmap()
	}
	for b = b[size:]; len(b) >= 4; {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		if binary.NativeEndian.Uint16(b[2:]) == cgroupID && n >= 12 {
			s.cgroup = binary.NativeEndian.Uint64(b[4:])
		}
		b = b[min(len(b), (n+3)&^3):]
	}
	if s.cgroup == 0 {
		return s, errors.New("this kernel is too old: it does not tell which service has a port")
	}
	return s, nil
}

// unitOf returns the service of a control group, for example "ssh.service" for "system.slice/ssh.service".
func unitOf(cgroup string) string {
	parts := strings.Split(cgroup, "/")
	for _, p := range parts {
		if p == "docker" || dockerScope.MatchString(p) || strings.HasPrefix(p, "libpod") || p == "machine.slice" {
			return inContainer
		}
	}
	if parts[0] != "system.slice" {
		return ""
	}
	for _, p := range parts[1:] {
		if strings.HasSuffix(p, ".service") || strings.HasSuffix(p, ".socket") {
			return p
		}
	}
	return ""
}

// hostServices connects the sockets with the services. cgroups is the folder /sys/fs/cgroup of the server.
func hostServices(cgroups string) ([]Service, error) {
	const cgroup2 = 0x63677270
	var st syscall.Statfs_t
	if err := syscall.Statfs(cgroups, &st); err != nil {
		return nil, err
	}
	if st.Type != cgroup2 {
		return nil, errors.New("the server does not use version 2 of the control groups")
	}
	socks, err := openSockets()
	if err != nil {
		return nil, err
	}
	// The number of a control group is the number of its folder.
	names := map[uint64]string{}
	err = filepath.WalkDir(cgroups, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil // A service can end at each moment.
		}
		if st, err := d.Info(); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				names[s.Ino], _ = filepath.Rel(cgroups, p)
			}
		}
		return nil
	})
	return joinServices(socks, names), err
}

func joinServices(socks []socket, cgroups map[uint64]string) []Service {
	type key struct {
		proto string
		port  int
		unit  string
	}
	open := map[key]bool{}
	for _, s := range socks {
		k, local := key{s.proto, s.port, unitOf(cgroups[s.cgroup])}, s.addr.IsLoopback()
		if s.port == 0 || s.proto == "udp" && s.port >= firstRandomPort || local && k.unit == "" || k.unit == inContainer && local ||
			strings.HasPrefix(k.unit, "docker.") && !slices.Contains(dockerPorts, s.port) {
			continue
		}
		open[k] = open[k] || !local
	}
	out := []Service{}
	for k, o := range open {
		if !unitName.MatchString(k.unit) {
			k.unit = ""
		}
		out = append(out, Service{Proto: k.proto, Port: k.port, Open: o, Unit: k.unit})
	}
	// If there are too many, a user must not push out the services of the system with many own ports.
	slices.SortFunc(out, func(x, y Service) int {
		return cmp.Or(common.BoolInt(y.Unit != "")-common.BoolInt(x.Unit != ""), common.BoolInt(y.Open)-common.BoolInt(x.Open), cmp.Compare(x.Port, y.Port), strings.Compare(x.Proto, y.Proto), strings.Compare(x.Unit, y.Unit))
	})
	if len(out) > maxServices {
		log.Printf("the server has %d open ports, and the report has only %d", len(out), maxServices)
		out = out[:maxServices]
	}
	return out
}

// unitFiles returns the files that can define a unit. An older program has only a script in /etc/init.d.
func unitFiles(unit string) []string {
	name, _, _ := strings.Cut(unit, "@")
	file := unit
	if name != unit {
		file = name + "@" + filepath.Ext(unit)
	}
	return []string{"/usr/lib/systemd/system/" + file, "/lib/systemd/system/" + file, "/etc/init.d/" + strings.TrimSuffix(file, ".service")}
}

// unitOwners finds the package of each unit in the lists of dpkg.
func unitOwners(root string, units []string) map[string]string {
	want, out := map[string][]string{}, map[string]string{}
	for _, u := range units {
		out[u] = ""
		for _, f := range unitFiles(u) {
			want[f] = append(want[f], u)
		}
	}
	lists, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/info/*.list"))
	for _, l := range lists {
		f, err := os.Open(l)
		if err != nil {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(l), ".list"), ":")
		for s := bufio.NewScanner(f); s.Scan(); {
			for _, u := range want[s.Text()] {
				if packageName.MatchString(name) {
					out[u] = name
				}
			}
		}
		f.Close()
	}
	for _, u := range units {
		// The unit of PostgreSQL is in a package for all versions. The program is in the package of its version.
		if m := postgresql.FindStringSubmatch(u); m != nil {
			if _, err := os.Stat(filepath.Join(root, "var/lib/dpkg/info/postgresql-"+m[1]+".list")); err == nil {
				out[u] = "postgresql-" + m[1]
			}
		}
	}
	return out
}

// services returns nil if the check does not work. After a short problem the last result stays, because an issue must not
// go away then.
func (g *Agent) services(ctx context.Context) []Service {
	var out []Service
	var err error
	if g.Spool == "" {
		out, err = hostServices(filepath.Join(g.Root, "sys/fs/cgroup"))
	} else if _, missing := os.Stat(g.Ports); missing != nil {
		err = missing // An old Compose file does not have this container.
	} else if err = docker.New("unix://"+g.Ports).Get(ctx, "/services", nil, &out); err == nil {
		err = checkServices(out)
	}
	if err != nil {
		if text := err.Error(); text != g.servicesErr { // The local agent looks each minute.
			g.servicesErr = text
			log.Printf("open services: %v", err)
		}
		if older(g.State.ServicesAt, maxAge) {
			return nil // The server then shows that the check does not work.
		}
		return g.State.Services
	}
	g.servicesErr = ""
	units := []string{}
	changed := dpkgTime(g.Root)
	if !changed.Equal(g.ownersAt) {
		g.owners, g.ownersAt = map[string]string{}, changed
	}
	for _, s := range out {
		if _, ok := g.owners[s.Unit]; !ok && s.Unit != "" && s.Unit != inContainer && !slices.Contains(units, s.Unit) {
			units = append(units, s.Unit)
		}
	}
	if len(units) > 0 {
		for u, p := range unitOwners(g.Root, units) {
			g.owners[u] = p
		}
	}
	for i := range out {
		out[i].Package = g.owners[out[i].Unit]
	}
	if out == nil {
		out = []Service{}
	}
	g.State.Services, g.State.ServicesAt = out, common.Now()
	return out
}

// RunPorts is for the server with Bilgewatch. Only a program in the network of the host sees its ports. So this container
// has no other task, and it has no files, no Docker and no rights. It answers only on a socket that is a file.
func RunPorts(ctx context.Context, listen, cgroups string) error {
	m := http.NewServeMux()
	m.HandleFunc("GET /_ping", func(http.ResponseWriter, *http.Request) {})
	m.HandleFunc("GET /services", func(w http.ResponseWriter, _ *http.Request) {
		out, err := hostServices(cgroups)
		if err != nil {
			log.Printf("open services: %v", err)
			http.Error(w, `{"message":"the check failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	if err := os.Remove(listen); err != nil && !os.IsNotExist(err) {
		return err
	}
	l, err := net.Listen("unix", listen)
	if err != nil {
		return err
	}
	if err := os.Chmod(listen, 0o600); err != nil {
		return err
	}
	srv := &http.Server{Handler: m, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	log.Printf("the list of the open ports is on %s", listen)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
