package docker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInventory(t *testing.T) {
	got := buildInventory(
		[]dockerImage{{ID: "sha256:1", RepoTags: []string{"redis:alpine", "redis:8"}}, {ID: "sha256:222222222222222"}, {ID: "sha256:3"}},
		[]ListedContainer{{Names: []string{"/r"}, Image: "redis:8", ImageID: "sha256:1", State: "running"}, {Names: []string{"/x"}, Image: "222", ImageID: "sha256:222222222222222", State: "exited"}}, nil)
	if len(got) != 3 || len(got[0].Containers) != 0 || got[1].Containers[0].Name != "r" || got[2].Name != "untagged:222222222222" {
		t.Errorf("%+v", got)
	}
	if WithTag("localhost:5000/a") != "localhost:5000/a:latest" || WithTag("a:1") != "a:1" {
		t.Error("withTag")
	}
}

func TestParseName(t *testing.T) {
	for in, want := range map[string]ImageName{
		"node:20":                   {"docker.io", "library/node", "20"},
		"axllent/mailpit":           {"docker.io", "axllent/mailpit", "latest"},
		"ghcr.io/org/app/x:1.2":     {"ghcr.io", "org/app/x", "1.2"},
		"reg.example:5000/a:b":      {"reg.example:5000", "a", "b"},
		"docker.io/library/nginx":   {"docker.io", "library/nginx", "latest"},
		"ghcr.io/a/b:1@sha256:0000": {"ghcr.io", "a/b", "1"},
	} {
		if got := ParseName(in); got != want {
			t.Errorf("%s: %+v", in, got)
		}
	}
}

func TestConnectContainer(t *testing.T) {
	imgs := []Image{{Name: "untagged:old", ImageID: "old"}, {Name: "redis:alpine", ImageID: "new"}, {Name: "app:1", ImageID: "app"}, {Name: "app:latest", ImageID: "app"}}
	for _, c := range []struct {
		id, ref         string
		running         bool
		project         string
		image, wantedIs string
	}{
		{"old", "redis:alpine", true, "", "untagged:old", "redis:alpine"},
		{"old", "redis:alpine", false, "shop", "untagged:old", "redis:alpine"},
		{"old", "redis:alpine", false, "", "untagged:old", ""},
		{"app", "app", true, "", "app:latest", ""},
		{"old", "docker.io/library/redis:alpine", true, "", "untagged:old", "redis:alpine"},
		{"old", "redis:alpine@sha256:1", true, "", "untagged:old", ""},
	} {
		x := ContainerInfo{Running: c.running, Project: c.project}
		x.connect(ListedContainer{ImageID: c.id}, c.ref, imgs)
		if x.ImageName != c.image || x.Wanted != c.wantedIs {
			t.Errorf("%+v: %+v", c, x)
		}
	}
}

func TestComposeLabels(t *testing.T) {
	real := composeLabels{"shop", "web", "/srv/shop"}
	for _, c := range []struct{ container, image, want composeLabels }{
		{real, composeLabels{}, real},
		{real, composeLabels{Project: "shop", Service: "web"}, real},
		{composeLabels{Project: "shop", Service: "web"}, composeLabels{Project: "shop", Service: "web"}, composeLabels{}}, // docker run of a built image
		{real, real, composeLabels{}}, // An image with a fake directory.
	} {
		if got := (ListedContainer{Labels: c.container}).compose(c.image); got != c.want {
			t.Errorf("%+v: %+v", c, got)
		}
	}
}

// The labels of a container count only if its image is known. Else a deleted image could set them.
func TestLabelsOfUnknownImage(t *testing.T) {
	images := "[]"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/images/json":
			io.WriteString(w, images)
		case "/containers/json":
			io.WriteString(w, `[{"Id":"abc","Names":["/x"],"ImageID":"sha256:1","State":"exited","Labels":{"com.docker.compose.project":"p","com.docker.compose.project.working_dir":"/srv/p"}}]`)
		default:
			io.WriteString(w, `{"Id":"abc","Name":"/x"}`)
		}
	}))
	defer s.Close()
	d := New("tcp://" + strings.TrimPrefix(s.URL, "http://"))
	for _, want := range []string{"", "/srv/p"} {
		inv, err := d.Inventory(context.Background())
		if err != nil || len(inv.Containers) != 1 || inv.Containers[0].Workdir != want {
			t.Errorf("want %q: %+v %v", want, inv, err)
		}
		images = `[{"Id":"sha256:1"}]`
	}
}
