package agent

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

func TestUnusedVolumes(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "docker.sock")
	srv := fakeDocker(t, sock)
	defer srv.Close()
	cl := docker.New("unix://" + sock)

	// The proxy does not send the place of the volume on the disk.
	w := httptest.NewRecorder()
	serveVolumes(w, httptest.NewRequest("GET", "/volumes", nil), cl, false)
	if b := w.Body.String(); w.Code != 200 || strings.Contains(b, "secret") || !strings.Contains(b, "shop_db") {
		t.Error(w.Code, b)
	}
	g := &Agent{Run: scan.Runner{DataDir: d}}
	v := g.unusedVolumes(t.Context(), cl)
	if v == nil || v.Anonymous != 2 || v.AnonymousSize != 120 || len(v.Named) != 2 || v.Named[0] != (docker.Volume{Name: "shop_db", Size: 500, Created: 1767323045}) || v.Named[1].Size != -1 {
		t.Fatalf("%+v", v)
	}
	if v.Check() != nil || g.State.VolumesAt == 0 {
		t.Error("the result is not valid", v)
	}
	at := g.State.VolumesAt - 100
	g.State.VolumesAt = at
	if g.unusedVolumes(t.Context(), cl); g.State.VolumesAt != at {
		t.Error("the agent asked for the sizes again too early")
	}
	srv.Close()
	if g.unusedVolumes(t.Context(), cl) != nil {
		t.Error("an error has a result")
	}
	for _, x := range []*docker.UnusedVolumes{{Anonymous: -1}, {AnonymousSize: -5}, {Named: []docker.Volume{{Name: "a b"}}}, {Named: []docker.Volume{{Name: "$(x)"}}}, {Named: []docker.Volume{{Name: "a", Size: -2}}}, {Named: make([]docker.Volume, docker.MaxVolumes+1)}} {
		if x.Check() == nil {
			t.Errorf("not refused: %+v", x)
		}
	}
}
