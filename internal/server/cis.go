package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"bilgewatch/internal/docker"
)

// This file compares the settings of the containers with the CIS Docker Benchmark. The numbers are from version 1.6.0.
// The texts are our own, because the license of the benchmark does not permit a copy.

const cisVersion = "1.6.0"

type cisControl struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Why    string `json:"why"`
	Fix    string `json:"fix"`
	Weight int    `json:"weight"` // The severity if the check fails. This is our own opinion.
	recent bool   // Only an agent with the revision 8 or higher sends the value.
	ok     func(c docker.Container) bool
}

func hasOption(c docker.Container, options ...string) bool {
	return slices.ContainsFunc(c.HostConfig.SecurityOpt, func(o string) bool {
		return slices.Contains(options, strings.Replace(strings.ToLower(o), "=", ":", 1))
	})
}

func noRule(c docker.Container, rule string) bool {
	return !slices.ContainsFunc(checkContainer(c), func(f Finding) bool { return f.Rule == rule })
}

var cisControls = []cisControl{
	{"4.1", "The container does not run as root", "An attacker who gets into the container has the rights of its user.", "Set \"user\" in the Compose file, or USER in the Dockerfile.", sevMedium, false,
		func(c docker.Container) bool {
			u, _, _ := strings.Cut(c.Config.User, ":")
			return u != "" && u != "0" && u != "root"
		}},
	{"4.6", "The container has a health check", "Docker sees only if the process runs, not if the service answers.", "Add \"healthcheck\" to the Compose file.", sevLow, true,
		func(c docker.Container) bool {
			h := c.Config.Healthcheck
			return h != nil && len(h.Test) > 0 && h.Test[0] != "NONE"
		}},
	{"5.2", "AppArmor protects the container", "AppArmor limits the files and rights that a container can use.", "Remove \"apparmor:unconfined\", and examine if AppArmor is active on the host.", sevMedium, false,
		func(c docker.Container) bool { return c.AppArmorProfile != "" && c.AppArmorProfile != "unconfined" }},
	{"5.4", "The container has no additional capabilities", "Each capability gives the container a part of the root rights.", "Remove the entries of \"cap_add\" that the software does not need.", sevMedium, false,
		func(c docker.Container) bool { return len(c.HostConfig.CapAdd) == 0 }},
	{"5.5", "The container is not privileged", "A privileged container has almost all rights on the host.", "Remove \"privileged: true\".", sevCritical, false,
		func(c docker.Container) bool { return !c.HostConfig.Privileged }},
	{"5.6", "No sensitive host directory is in the container", "The container can read or change system files of the host.", "Mount only the necessary subdirectory, and use \":ro\" if possible.", sevHigh, false,
		func(c docker.Container) bool { return noRule(c, "CTR-003") }},
	{"5.8", "No port below 1024 is open to the network", "These ports are for system services. A container needs them only if it is the web server or mail server.", "Use a port above 1024 behind your reverse proxy.", sevLow, false,
		func(c docker.Container) bool {
			for _, bs := range c.HostConfig.PortBindings {
				for _, b := range bs {
					first, _, _ := strings.Cut(b.HostPort, "-")
					if n, err := strconv.Atoi(first); err == nil && n > 0 && n < 1024 && docker.PublicIP(b.HostIp) {
						return false
					}
				}
			}
			return true
		}},
	{"5.10", "The container does not use the network of the host", "The container can open all local services of the host.", "Remove \"network_mode: host\", and publish the necessary ports.", sevMedium, false,
		func(c docker.Container) bool { return c.HostConfig.NetworkMode != "host" }},
	{"5.11", "The memory has a limit", "One container can use all memory, and then the other services stop.", "Set \"mem_limit\" in the Compose file.", sevLow, true,
		func(c docker.Container) bool { return c.HostConfig.Memory > 0 }},
	{"5.12", "The CPU time has a limit", "One container can make all other services slow.", "Set \"cpus\" in the Compose file.", sevLow, true,
		func(c docker.Container) bool { return c.HostConfig.NanoCpus > 0 || c.HostConfig.CpuQuota > 0 }},
	{"5.13", "The root file system is read-only", "An attacker can put programs into the container.", "Set \"read_only: true\", and add \"tmpfs\" or volumes for the folders that the software writes to.", sevLow, false,
		func(c docker.Container) bool { return c.HostConfig.ReadonlyRootfs }},
	{"5.14", "No port is open on all network interfaces", "Docker opens the port also in networks that you did not think of.", "Bind the port to an address, for example \"127.0.0.1:8080:80\".", sevMedium, false,
		func(c docker.Container) bool {
			for _, bs := range c.HostConfig.PortBindings {
				for _, b := range bs {
					if b.HostIp == "" || b.HostIp == "0.0.0.0" || b.HostIp == "::" {
						return false
					}
				}
			}
			return !c.HostConfig.PublishAllPorts
		}},
	{"5.15", "Docker restarts the container a maximum of 5 times", "A container that always starts again can hide a problem. Many teams decide against this rule, because a service must come back after a restart of the host.", "Set \"restart: on-failure:5\" if this agrees with your operation.", sevLow, true,
		func(c docker.Container) bool {
			p := c.HostConfig.RestartPolicy
			return p.Name == "" || p.Name == "no" || p.Name == "on-failure" && p.MaximumRetryCount > 0 && p.MaximumRetryCount <= 5
		}},
	{"5.16", "The container does not see the processes of the host", "The container can read data of host processes, or stop them.", "Remove \"pid: host\".", sevHigh, false,
		func(c docker.Container) bool { return c.HostConfig.PidMode != "host" }},
	{"5.17", "The container does not share the memory of the host", "The container can read shared memory of host processes.", "Remove \"ipc: host\".", sevMedium, false,
		func(c docker.Container) bool { return c.HostConfig.IpcMode != "host" }},
	{"5.18", "The container has no direct access to devices", "With a device, the container gets around a part of the isolation.", "Remove the entries of \"devices\" that the software does not need.", sevMedium, true,
		func(c docker.Container) bool { return len(c.HostConfig.Devices) == 0 }},
	{"5.20", "Mounts of the container do not go back to the host", "With the mode \"shared\", a mount in the container also appears on the host.", "Remove \"shared\" or \"rshared\" from the volume.", sevMedium, true,
		func(c docker.Container) bool {
			return !slices.ContainsFunc(c.Mounts, func(m docker.ContainerMount) bool { return m.Propagation == "shared" || m.Propagation == "rshared" })
		}},
	{"5.21", "The container cannot change the name of the host", "With the UTS namespace of the host, the container can change the host name.", "Remove \"uts: host\".", sevLow, true,
		func(c docker.Container) bool { return c.HostConfig.UTSMode != "host" }},
	{"5.22", "Seccomp protects the container", "Seccomp blocks system calls that containers usually do not need.", "Remove \"seccomp:unconfined\" from \"security_opt\".", sevHigh, false,
		func(c docker.Container) bool { return !hasOption(c, "seccomp:unconfined") }},
	{"5.26", "Programs cannot get more rights", "Without this option, a program such as sudo can change to the root user.", "Add \"no-new-privileges:true\" to \"security_opt\".", sevMedium, false,
		func(c docker.Container) bool { return hasOption(c, "no-new-privileges", "no-new-privileges:true") }},
	{"5.29", "The number of processes has a limit", "One container can start processes until the host stops.", "Set \"pids_limit\" in the Compose file.", sevLow, true,
		func(c docker.Container) bool { return c.HostConfig.PidsLimit != nil && *c.HostConfig.PidsLimit > 0 }},
	{"5.30", "The container does not use the default network", "All containers in the default network can connect to each other.", "Make a network for each project. Docker Compose does this automatically.", sevLow, false,
		func(c docker.Container) bool {
			return !slices.Contains([]string{"", "default", "bridge"}, c.HostConfig.NetworkMode)
		}},
	{"5.31", "The container does not turn off the user namespace", "User namespaces give the root user of a container no rights on the host.", "Remove \"userns_mode: host\".", sevMedium, true,
		func(c docker.Container) bool { return c.HostConfig.UsernsMode != "host" }},
	{"5.32", "The Docker socket is not in the container", "The socket gives full control of the host.", "Remove the mount, or put a socket proxy between them.", sevCritical, false,
		func(c docker.Container) bool { return noRule(c, "CTR-002") }},
}

// inventoryOf reads only the Docker part of the last report of a host.
func (a *App) inventoryOf(host int64) (*docker.Inventory, error) {
	b, err := os.ReadFile(a.hostFile(host))
	if errors.Is(err, os.ErrNotExist) {
		return &docker.Inventory{}, nil
	} else if err != nil {
		return nil, err
	}
	var rep struct {
		Token     string
		Inventory *docker.Inventory
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, err
	}
	if rep.Inventory == nil || !a.ownFile(host, rep.Token) {
		return &docker.Inventory{}, nil
	}
	return rep.Inventory, nil
}

type neighbor struct {
	Name    string `json:"name"`
	Network string `json:"network"`
}

// neighbors returns for each container the other running containers that are in one of its Docker networks.
func (a *App) neighbors(host int64) (map[string][]neighbor, error) {
	inv, err := a.inventoryOf(host)
	if err != nil {
		return nil, err
	}
	in, out := map[string][]string{}, map[string][]neighbor{}
	for _, c := range inv.Containers {
		for n := range c.Inspect.NetworkSettings.Networks {
			if c.Running && n != "host" && n != "none" {
				in[n] = append(in[n], c.Name)
			}
		}
	}
	names := make([]string, 0, len(in))
	for n := range in {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		slices.Sort(in[n])
		for _, x := range in[n] {
			for _, y := range in[n] {
				if len(out[x]) < 50 && x != y && !slices.ContainsFunc(out[x], func(o neighbor) bool { return o.Name == y }) {
					out[x] = append(out[x], neighbor{y, n})
				}
			}
		}
	}
	return out, nil
}

type cisResult struct {
	cisControl
	Passed  int     `json:"passed"`
	Failed  []int64 `json:"failed"`  // The IDs of the containers.
	Unknown []int64 `json:"unknown"` // The agent is too old.
}

func (a *App) getCIS(_ http.ResponseWriter, r *http.Request) (any, error) {
	list, err := rows(a.db, `SELECT t.id,t.name,t.kind,t.host_id,t.project,t.running FROM targets t
		WHERE t.kind='container' AND t.present=1 AND t.enabled=1`+viewSQL(r.URL.Query())+" ORDER BY t.host_id,t.name")
	if err != nil {
		return nil, err
	}
	results := make([]cisResult, len(cisControls))
	for i, c := range cisControls {
		results[i] = cisResult{cisControl: c, Failed: []int64{}, Unknown: []int64{}}
	}
	settings, containers := map[int64]map[string]docker.Container{}, []map[string]any{}
	for _, t := range list {
		id, host := t["id"].(int64), t["host_id"].(int64)
		if settings[host] == nil {
			inv, err := a.inventoryOf(host)
			if err != nil {
				return nil, err
			}
			settings[host] = map[string]docker.Container{}
			for _, c := range inv.Containers {
				settings[host][c.Name] = c.Inspect
			}
		}
		c, ok := settings[host][t["name"].(string)]
		if !ok {
			continue // The container is new, or the report is gone.
		}
		containers = append(containers, t)
		for i := range results {
			switch x := &results[i]; {
			case x.recent && c.HostConfig.RestartPolicy == nil:
				x.Unknown = append(x.Unknown, id)
			case x.ok(c):
				x.Passed++
			default:
				x.Failed = append(x.Failed, id)
			}
		}
	}
	return map[string]any{"version": cisVersion, "controls": results, "containers": containers}, nil
}
