package server

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

func TestCIS(t *testing.T) {
	good := `{"AppArmorProfile":"docker-default","Config":{"User":"1000:1000","Healthcheck":{"Test":["CMD","true"]}},"HostConfig":{"ReadonlyRootfs":true,"NetworkMode":"shop","Memory":1000,"NanoCpus":1000,"PidsLimit":100,
		"SecurityOpt":["no-new-privileges=true"],"RestartPolicy":{"Name":"on-failure","MaximumRetryCount":5},"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]}},"NetworkSettings":{"Networks":{"shop":{"IPAddress":"172.18.0.2"}}}}`
	wrong := `{"Config":{"User":"0:0","Healthcheck":{"Test":["NONE"]}},"HostConfig":{"Privileged":true,"NetworkMode":"host","PidMode":"host","IpcMode":"host","UTSMode":"host","UsernsMode":"host","CapAdd":["SYS_ADMIN"],
		"SecurityOpt":["seccomp=unconfined"],"RestartPolicy":{"Name":"always"},"Devices":[{"PathOnHost":"/dev/sda"}],"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"80"}]}},
		"Mounts":[{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/s"},{"Type":"bind","Source":"/etc","Destination":"/e","RW":true,"Propagation":"rshared"}],"NetworkSettings":{"Networks":{"host":{}}}}`
	read := func(s string) (c docker.Container) {
		t.Helper()
		if err := json.Unmarshal([]byte(s), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, _ := testApp(t)
	inv := &docker.Inventory{}
	for _, c := range []struct{ name, settings string }{{"good", good}, {"wrong", wrong}, {"old", `{"HostConfig":{"NetworkMode":"shop"},"NetworkSettings":{}}`}, {"friend", good}} {
		inv.Containers = append(inv.Containers, docker.ContainerInfo{Name: c.name, Hash: c.name, Running: true, Inspect: read(c.settings)})
	}
	tx, err := a.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveInventory(tx, 0, inv, common.Now()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := a.keepReport(0, agent.Report{Docker: true, Inventory: inv}); err != nil {
		t.Fatal(err)
	}
	v, err := a.getCIS(nil, httptest.NewRequest("GET", "/api/cis", nil))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, c := range v.(map[string]any)["containers"].([]map[string]any) {
		ids[c["name"].(string)] = c["id"].(int64)
	}
	if len(ids) != 4 {
		t.Fatalf("containers: %v", ids)
	}
	for _, x := range v.(map[string]any)["controls"].([]cisResult) {
		if slices.Contains(x.Failed, ids["good"]) || !slices.Contains(x.Failed, ids["wrong"]) && x.ID != "5.29" && x.ID != "5.30" {
			t.Errorf("%s: the containers with a problem are %v, IDs %v", x.ID, x.Failed, ids)
		}
		if x.recent != slices.Contains(x.Unknown, ids["old"]) || len(x.Unknown) > 1 {
			t.Errorf("%s: unknown %v", x.ID, x.Unknown)
		}
	}
	near, err := a.neighbors(0)
	if err != nil || len(near["good"]) != 1 || near["good"][0] != (neighbor{"friend", "shop"}) || len(near["wrong"]) != 0 {
		t.Errorf("neighbors: %v %v", near, err)
	}
	// The addresses of a network must not pass the socket proxy.
	if b, _ := json.Marshal(read(good)); strings.Contains(string(b), "172.18.0.2") {
		t.Errorf("the settings contain an address: %s", b)
	}
}
