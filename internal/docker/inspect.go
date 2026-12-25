package docker

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"slices"
	"strings"
)

// Container has only the fields that the checks need. The socket proxy sends
// containers through this type, so environment variables and labels never leave the proxy. The list call sends three Compose labels.
type Container struct {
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
	Mounts []ContainerMount
}

type ContainerMount struct {
	Type, Source, Destination string
	RW                        bool
	Propagation               string `json:",omitempty"`
}

func (d *Client) Inspect(ctx context.Context, id string) (Container, error) {
	var c Container
	err := d.Get(ctx, "/containers/"+id+"/json", nil, &c)
	return c, err
}

// hash changes when the configuration changes. The state is not part of the configuration.
func (c Container) Hash() string {
	c.State.Status = ""
	// Docker does not return the mounts in a fixed order.
	c.Mounts = slices.SortedFunc(slices.Values(c.Mounts), func(x, y ContainerMount) int {
		return cmp.Or(strings.Compare(x.Destination, y.Destination), strings.Compare(x.Source, y.Source))
	})
	b, _ := json.Marshal(c)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func PublicIP(ip string) bool {
	p := net.ParseIP(ip)
	return p == nil || !p.IsLoopback()
}

// PublicPorts returns the ports that other computers can reach.
func (c Container) PublicPorts() []string {
	var out []string
	for port, bs := range c.HostConfig.PortBindings {
		for _, b := range bs {
			if PublicIP(b.HostIp) {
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
			if s := "random port to " + port; Port.MatchString(port) && len(c.HostConfig.PortBindings[port]) == 0 && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}
