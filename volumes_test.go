package main

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnusedVolumes(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "docker.sock")
	srv := fakeDocker(t, sock)
	defer srv.Close()
	docker := NewDocker("unix://" + sock)

	// The proxy does not send the place of the volume on the disk.
	w := httptest.NewRecorder()
	serveVolumes(w, httptest.NewRequest("GET", "/volumes", nil), docker, false)
	if b := w.Body.String(); w.Code != 200 || strings.Contains(b, "secret") || !strings.Contains(b, "shop_db") {
		t.Error(w.Code, b)
	}
	g := &agent{app: &App{cfg: Config{DataDir: d}}}
	v := g.unusedVolumes(t.Context(), docker)
	if v == nil || v.Anonymous != 2 || v.AnonymousSize != 120 || len(v.Named) != 2 || v.Named[0] != (volume{"shop_db", 500, 1767323045}) || v.Named[1].Size != -1 {
		t.Fatalf("%+v", v)
	}
	if v.check() != nil || g.state.VolumesAt == 0 {
		t.Error("the result is not valid", v)
	}
	at := g.state.VolumesAt - 100
	g.state.VolumesAt = at
	if g.unusedVolumes(t.Context(), docker); g.state.VolumesAt != at {
		t.Error("the agent asked for the sizes again too early")
	}
	srv.Close()
	if g.unusedVolumes(t.Context(), docker) != nil {
		t.Error("an error has a result")
	}
	for _, x := range []*unusedVolumes{{Anonymous: -1}, {AnonymousSize: -5}, {Named: []volume{{Name: "a b"}}}, {Named: []volume{{Name: "$(x)"}}}, {Named: []volume{{Name: "a", Size: -2}}}, {Named: make([]volume, maxVolumes+1)}} {
		if x.check() == nil {
			t.Errorf("not refused: %+v", x)
		}
	}
}

func TestUrgent(t *testing.T) {
	a, _ := testApp(t)
	a.db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'image','a',1,1)`)
	for i, c := range []struct {
		sev        int
		cvss, epss float64
		kev, want  bool
	}{{3, 5, 0.2, false, true}, {2, 9.2, 0.5, false, true}, {2, 8.9, 0.5, false, false}, {1, 9.8, 0.5, false, false}, {4, 9.8, 0.05, false, false}, {1, 0, 0, true, true}} {
		a.db.Exec("DELETE FROM findings")
		id := string(rune('A' + i))
		a.db.Exec("INSERT INTO rules(id,class,title,cvss,epss,kev) VALUES(?,'vuln','x',?,?,?)", id, c.cvss, c.epss, c.kev)
		if _, err := a.db.Exec("INSERT INTO findings(target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(1,'1','vuln',?,?,1,1)", id, c.sev); err != nil {
			t.Fatal(err)
		}
		n, err := row(a.db, "SELECT COUNT(*) n"+fromOpen+" AND "+urgent)
		if err != nil || n["n"] != int64(b2i(c.want)) {
			t.Errorf("%+v: %v %v", c, n, err)
		}
	}
}
