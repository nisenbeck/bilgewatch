package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"bilgewatch/internal/docker"
)

// The maker of an image can write each text as a port. This must not stop the report of the host.
func TestPortsOfAnImage(t *testing.T) {
	var c docker.Container
	if err := json.Unmarshal([]byte(`{"Config":{"ExposedPorts":{"8080":{},"8080/tcp":{},"$PORT":{},"53/udp":{}}},"HostConfig":{"PublishAllPorts":true}}`), &c); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.PublicPorts(), ", "); got != "random port to 53/udp, random port to 8080/tcp" {
		t.Error(got)
	}
	r := Report{Token: "t", Hostname: "h", Docker: true, Inventory: &docker.Inventory{Containers: []docker.ContainerInfo{{Name: "app", ImageName: "app:1", Inspect: c}}}}
	if err := r.Check(true); err != nil {
		t.Error(err)
	}
}
