package server

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"bilgewatch/internal/docker"
)

var containerRules = map[string]Rule{
	"CTR-001": {Title: "The container is privileged", Description: "A privileged container has almost all rights of the root user on the host. An attacker in the container can take control of the host.",
		Resolution: "Remove \"privileged: true\". Give only the necessary capabilities or devices with cap_add or devices."},
	"CTR-002": {Title: "The Docker socket is in the container", Description: "The Docker socket gives full control of Docker, and thus root rights on the host. A read-only mount does not prevent this.",
		Resolution: "Remove the mount. If the software needs Docker data, put a socket proxy between them that permits only the necessary calls. " +
			"The service docker-proxy of Bilgewatch is such a proxy and needs the mount. If this is your docker-proxy, add an exception for only this container."},
	"CTR-003": {Title: "A sensitive host directory is in the container", Description: "The container can read or change important files of the host.",
		Resolution: "Mount only the necessary subdirectory, and use \":ro\" if the container does not write. " +
			"The services docker-proxy (/etc) and local-agent (/usr) of Bilgewatch need these mounts for their checks, and only read them. If this is one of them, add an exception for only this container."},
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
	databasePorts  = map[string]string{"1433": "Microsoft SQL Server", "2375": "the Docker API", "3306": "MySQL or MariaDB", "5432": "PostgreSQL", "6379": "Redis or Valkey",
		"9200": "Elasticsearch or OpenSearch", "11211": "Memcached", "27017": "MongoDB"}
)

func checkContainer(c docker.Container) []Finding {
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
	for _, p := range c.PublicPorts() {
		sev, port := sevMedium, strings.Split(p[strings.LastIndex(p, " ")+1:], "/")[0]
		msg := "Host port " + p
		if databasePorts[port] != "" {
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

func containerReport(c docker.Container) Normalized {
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
