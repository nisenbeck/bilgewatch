package server

import (
	"encoding/json"
	"testing"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

func TestReach(t *testing.T) {
	a, _ := testApp(t)
	var local, public docker.Container
	if err := json.Unmarshal([]byte(`{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]}}}`), &local); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"}]}}}`), &public); err != nil {
		t.Fatal(err)
	}
	save := func() {
		t.Helper()
		ref := func(n string) []docker.ContainerRef { return []docker.ContainerRef{{Name: n, State: "running"}} }
		tx, err := a.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := saveInventory(tx, 0, &docker.Inventory{
			Images: []docker.Image{{Name: "web:1", ImageID: "1", Containers: ref("web")}, {Name: "app:1", ImageID: "2", Containers: ref("app")}, {Name: "db:1", ImageID: "3", Containers: ref("db")}},
			Containers: []docker.ContainerInfo{{Name: "web", ImageName: "web:1", Running: true, Exposed: true, Inspect: public}, {Name: "app", ImageName: "app:1", Running: true, Exposed: len(local.PublicPorts()) > 0, Inspect: local},
				{Name: "db", ImageName: "db:1", Running: true}, {Name: "stopped", ImageName: "db:1", Exposed: true, Inspect: public}},
		}, common.Now()); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		var got string
		if err := a.db.QueryRow("SELECT GROUP_CONCAT(name,' ') FROM (SELECT name FROM targets WHERE exposed=1 ORDER BY name)").Scan(&got); err != nil || got != want {
			t.Errorf("open to the network: %q, want %q, %v", got, want, err)
		}
	}
	id := func(name string) (n int64) {
		if err := a.db.QueryRow("SELECT id FROM targets WHERE name=?", name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	save()
	check("web web:1")
	for name, choice := range map[string]string{"app": "public", "web": "internal"} {
		if err := a.setReach(id(name), choice); err != nil {
			t.Fatal(err)
		}
	}
	check("app app:1")
	save() // The next report must not change the decision of the user.
	check("app app:1")
	cs, err := a.containersOf("t.name='app:1'")
	if err != nil || len(cs) != 1 || cs[0]["name"] != "app" || cs[0]["port"] != int64(portLocal) || cs[0]["choice"] != "public" {
		t.Error(cs, err)
	}
	if a.setReach(id("app:1"), "public") == nil || a.setReach(id("app"), "x") == nil || a.setReach(999, "public") == nil {
		t.Error("an invalid value must be refused")
	}
	// "Internal" was correct only without a public port.
	if err := a.setReach(id("app"), "internal"); err != nil {
		t.Fatal(err)
	}
	local = public
	save()
	check("app app:1")
}

func TestPorts(t *testing.T) {
	c := func(id, s string) docker.ContainerInfo {
		x := docker.ContainerInfo{Name: id}
		if err := json.Unmarshal([]byte(s), &x.Inspect); err != nil {
			t.Fatal(err)
		}
		x.Inspect.ID, x.Exposed = id, len(x.Inspect.PublicPorts()) > 0
		return x
	}
	inv := &docker.Inventory{Containers: []docker.ContainerInfo{
		c("all", `{"Config":{"ExposedPorts":{"80/tcp":{}}},"HostConfig":{"PortBindings":{},"PublishAllPorts":true}}`), // docker run -P
		c("no", `{"Config":{"ExposedPorts":{"80/tcp":{}}},"HostConfig":{"PortBindings":{}}}`),
		c("vpn", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"80"}]}}}`),
		c("app", `{"HostConfig":{"NetworkMode":"container:vpn"}}`), c("lost", `{"HostConfig":{"NetworkMode":"container:x"}}`)}}
	for i, want := range []int{portNetwork, portNone, portNetwork, portNetwork, portNone} {
		if got := reachOf(inv, inv.Containers[i]); got != want {
			t.Errorf("%s: %d, want %d", inv.Containers[i].Name, got, want)
		}
	}
}
