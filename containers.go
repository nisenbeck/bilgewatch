package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"slices"
	"strings"
)

// containerInspect has only the fields that the checks need. The socket proxy sends
// containers through this type, so environment variables and labels never leave the proxy. The list call sends three Compose labels.
type containerInspect struct {
	ID              string `json:"Id"`
	Name, Image     string
	AppArmorProfile string
	State           struct{ Status string }
	Config          struct {
		Image, User  string
		ExposedPorts map[string]struct{}      `json:",omitempty"`
		Healthcheck  *struct{ Test []string } `json:",omitempty"`
	}
	HostConfig struct {
		Privileged, ReadonlyRootfs    bool
		PublishAllPorts               bool `json:",omitempty"`
		NetworkMode, PidMode, IpcMode string
		CapAdd, SecurityOpt           []string
		PortBindings                  map[string][]struct{ HostIp, HostPort string }
		// Docker always sends a restart policy. If it is missing, the agent is too old to send the fields below.
		RestartPolicy *struct {
			Name              string
			MaximumRetryCount int
		} `json:",omitempty"`
		Memory, NanoCpus, CpuQuota int64                         `json:",omitempty"`
		PidsLimit                  *int64                        `json:",omitempty"`
		Devices                    []struct{ PathOnHost string } `json:",omitempty"`
		UTSMode, UsernsMode        string                        `json:",omitempty"`
	}
	// Of the networks, only the names pass the socket proxy.
	NetworkSettings struct {
		Networks map[string]struct{} `json:",omitempty"`
	}
	Mounts []containerMount
}

type containerMount struct {
	Type, Source, Destination string
	RW                        bool
	Propagation               string `json:",omitempty"`
}

func (d *Docker) Inspect(ctx context.Context, id string) (containerInspect, error) {
	var c containerInspect
	err := d.get(ctx, "/containers/"+id+"/json", nil, &c)
	return c, err
}

// hash changes when the configuration changes. The state is not part of the configuration.
func (c containerInspect) hash() string {
	c.State.Status = ""
	// Docker does not return the mounts in a fixed order.
	c.Mounts = slices.SortedFunc(slices.Values(c.Mounts), func(x, y containerMount) int {
		return cmp.Or(strings.Compare(x.Destination, y.Destination), strings.Compare(x.Source, y.Source))
	})
	b, _ := json.Marshal(c)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func publicIP(ip string) bool {
	p := net.ParseIP(ip)
	return p == nil || !p.IsLoopback()
}

// publicPorts returns the ports that other computers can reach.
func (c containerInspect) publicPorts() []string {
	var out []string
	for port, bs := range c.HostConfig.PortBindings {
		for _, b := range bs {
			if publicIP(b.HostIp) {
				host := b.HostPort
				if host == "" {
					host = "random port"
				}
				if s := host + " to " + port; !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
	}
	if c.HostConfig.PublishAllPorts { // "docker run -P"
		for port := range c.Config.ExposedPorts {
			// The maker of the image writes these ports, so the protocol can be missing, or the text is not a port.
			if !strings.Contains(port, "/") {
				port += "/tcp"
			}
			if s := "random port to " + port; dockerPort.MatchString(port) && len(c.HostConfig.PortBindings[port]) == 0 && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}

var containerRules = map[string]Rule{
	"CTR-001": {Title: "The container is privileged", Description: "A privileged container has almost all rights of the root user on the host. An attacker in the container can take control of the host.",
		Resolution: "Remove \"privileged: true\". Give only the necessary capabilities or devices with cap_add or devices."},
	"CTR-002": {Title: "The Docker socket is in the container", Description: "The Docker socket gives full control of Docker, and thus root rights on the host. A read-only mount does not prevent this.",
		Resolution: "Remove the mount. If the software needs Docker data, put a socket proxy between them that permits only the necessary calls."},
	"CTR-003": {Title: "A sensitive host directory is in the container", Description: "The container can read or change important files of the host.",
		Resolution: "Mount only the necessary subdirectory, and use \":ro\" if the container does not write."},
	"CTR-004": {Title: "The container shares a namespace with the host", Description: "Without a separate namespace, the container can see the network, the processes or the shared memory of the host.",
		Resolution: "Remove network_mode, pid or ipc with the value \"host\". Publish the necessary ports instead."},
	"CTR-005": {Title: "The container has dangerous capabilities", Description: "With these capabilities, an attacker can get around the isolation of the container.",
		Resolution: "Remove the capabilities from cap_add. Examine if the software operates without them."},
	"CTR-006": {Title: "A port is open to the network", Description: "Docker publishes this port on all network interfaces or on a network address. Docker writes its own firewall rules. For this reason, ufw does not block the port.",
		Resolution: "If only the host or a reverse proxy uses the port, bind it to 127.0.0.1. Example: \"127.0.0.1:8080:80\"."},
	"CTR-007": {Title: "A kernel protection is off", Description: "Seccomp and AppArmor limit the system calls and the file access of a container. This container operates without this protection.",
		Resolution: "Remove \"seccomp:unconfined\" and \"apparmor:unconfined\" from security_opt."},
}

var (
	highCaps       = []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"}
	mediumCaps     = []string{"NET_ADMIN", "SYS_BOOT", "SYS_TIME"}
	sensitivePaths = []string{"/", "/boot", "/dev", "/etc", "/home", "/proc", "/root", "/run", "/sys", "/usr", "/var", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/run"}
	databasePorts  = []string{"1433", "2375", "3306", "5432", "6379", "9200", "11211", "27017"}
)

func checkContainer(c containerInspect) []Finding {
	var out []Finding
	add := func(rule, location, msg string, sev int) {
		out = append(out, Finding{Class: "container", Rule: rule, Location: location, Message: msg, Sev: sev})
	}
	if c.HostConfig.Privileged {
		add("CTR-001", "privileged", "privileged: true", sevCritical)
	}
	for _, m := range c.Mounts {
		if m.Type != "bind" {
			continue
		}
		src, mode := path.Clean(m.Source), "read-only"
		if m.RW {
			mode = "read and write"
		}
		msg := fmt.Sprintf("%s is mounted at %s (%s)", src, m.Destination, mode)
		switch {
		case slices.Contains([]string{"docker.sock", "containerd.sock", "podman.sock"}, path.Base(src)):
			add("CTR-002", src, msg, sevCritical)
		case src == "/":
			add("CTR-003", src, msg, sevCritical)
		case slices.Contains(sensitivePaths, src) && m.RW:
			add("CTR-003", src, msg, sevHigh)
		case slices.Contains(sensitivePaths, src), m.RW && strings.HasPrefix(src, "/etc/"):
			add("CTR-003", src, msg, sevMedium)
		}
	}
	for _, ns := range []struct {
		key, mode string
		sev       int
	}{{"pid", c.HostConfig.PidMode, sevHigh}, {"network_mode", c.HostConfig.NetworkMode, sevMedium}, {"ipc", c.HostConfig.IpcMode, sevMedium}} {
		if ns.mode == "host" {
			add("CTR-004", ns.key, ns.key+": host", ns.sev)
		}
	}
	for _, x := range c.HostConfig.CapAdd {
		x = strings.TrimPrefix(strings.ToUpper(x), "CAP_")
		if slices.Contains(highCaps, x) {
			add("CTR-005", x, "cap_add: "+x, sevHigh)
		} else if slices.Contains(mediumCaps, x) {
			add("CTR-005", x, "cap_add: "+x, sevMedium)
		}
	}
	for _, p := range c.publicPorts() {
		sev, port := sevMedium, strings.Split(p[strings.LastIndex(p, " ")+1:], "/")[0]
		msg := "Host port " + p
		if slices.Contains(databasePorts, port) {
			sev, msg = sevHigh, msg+". This is a usual port of a database or an administration service."
		}
		add("CTR-006", p, msg, sev)
	}
	for _, o := range c.HostConfig.SecurityOpt {
		o = strings.Replace(strings.ToLower(o), "=", ":", 1)
		if o == "seccomp:unconfined" || o == "apparmor:unconfined" {
			add("CTR-007", o, "security_opt: "+o, sevHigh)
		}
	}
	return out
}

func containerReport(c containerInspect) Normalized {
	n := Normalized{Findings: checkContainer(c), Rules: map[string]Rule{}}
	for i := range n.Findings {
		f := &n.Findings[i]
		f.FP = strings.Join([]string{f.Class, f.Rule, f.Location}, "|")
		r := containerRules[f.Rule]
		r.ID, r.Class = f.Rule, "container"
		n.Rules[f.Rule] = r
	}
	return n
}
