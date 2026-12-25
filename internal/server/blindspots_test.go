package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestNoticeFor(t *testing.T) {
	postgis := hubRepo{Status: "active", Description: "PostGIS is a spatial database extender.", Full: "# postgis/postgis\n> **Breaking change:** Debian images moved to **trixie** with PostGIS **3.7**; `*-3.5` and `*-3.6` tags are no longer updated.\n> PostGIS 3.7 no longer provides the `postgis_tiger_geocoder`.\n"}
	for _, c := range []struct {
		repo      hubRepo
		tag, want string
	}{
		{hubRepo{Status: "archived", Description: "Unprivileged NGINX", Full: "This registry is no longer maintained, please use https://example.org/ instead."}, "1.31", "The repository is archived. This registry is no longer maintained, please use https://example.org/ instead."},
		{hubRepo{Status: "archived"}, "1", "The repository is archived."},
		{hubRepo{Description: "DEPRECATED; The official build of CentOS."}, "7", "DEPRECATED; The official build of CentOS."},
		{hubRepo{Full: "# **DEPRECATION NOTICE**\n\nUse a different\u202e image.\n"}, "8", "Use a different  image."},
		{hubRepo{Full: "This image is officially deprecated and all users must change."}, "8", "This image is officially deprecated and all users must change."},
		{postgis, "18-3.6", "`*-3.5` and `*-3.6` tags are no longer updated."},
		{postgis, "18-3.7", ""},
		{hubRepo{Status: "active", Full: "PHP 7 is no longer supported.\n## Deprecated options\nThe option X is deprecated. This image does not need root."}, "8", ""},
	} {
		if got := noticeFor(c.repo, c.tag); got != c.want {
			t.Errorf("%s: %q, want %q", c.tag, got, c.want)
		}
	}
	if s := noticeFor(hubRepo{Description: "Deprecated " + strings.Repeat("ä", 5000)}, "1"); len(s) > 310 {
		t.Error("the text is too long:", len(s))
	}
}

func TestAbandonedImages(t *testing.T) {
	a, h := testApp(t)
	asked := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		w.Write([]byte(`{"status_description":"archived","description":"","full_description":null}`))
	}))
	defer srv.Close()
	defer func(s string) { hubAPI = s }(hubAPI)
	hubAPI = srv.URL + "/"
	exec := func(q string) {
		t.Helper()
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO targets(id,kind,name,origin,update_state,in_use,diff_ids,created,first_seen,last_seen) VALUES
		(1,'image','old/base:1','registry','current',0,'a',unixepoch(),1,1),(2,'image','old/base:2','registry','current',0,'x',unixepoch(),1,1),
		(3,'image','own/secret-name:1','local','',1,'a,b',unixepoch(),1,1),(4,'image','ghcr.io/a/b:1','registry','current',1,'c',unixepoch()-100*86400,1,1),
		(5,'image','ghcr.io/a/new:1','registry','current',1,'d',unixepoch()-86400,1,1)`)
	exec(`INSERT INTO rules(id,class,title) VALUES('CVE-2026-1','vuln','x')`)
	exec(`INSERT INTO findings(target_id,fp,class,rule,pkg,fixed,sev,location,first_seen,last_seen) VALUES(4,'1','vuln','CVE-2026-1','p','2',4,'',1,1),(4,'2','vuln','CVE-2026-1','lib','2',4,'/app',1,1),(5,'1','vuln','CVE-2026-1','p','2',4,'',1,1)`)
	for range 2 { // The second check has nothing to do.
		if err := a.checkNotices(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(asked, []string{"/old/base/"}) {
		t.Error("questions to Docker Hub:", asked)
	}
	for q, want := range map[string]int{"": 3, "?scope=in_use": 2} {
		var out struct {
			Abandoned []struct {
				Name, Notice string
				Stuck        int
				UsedBy       []string `json:"used_by"`
			}
		}
		if err := json.Unmarshal(call(h, "GET", "/api/actions"+q, "").Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Abandoned) != want {
			t.Fatalf("%q: %+v", q, out.Abandoned)
		}
		if x := out.Abandoned[0]; x.Name != "old/base:1" || !slices.Equal(x.UsedBy, []string{"own/secret-name:1"}) {
			t.Errorf("the base image of an image in use: %+v", x)
		}
		if x := out.Abandoned[want-1]; x.Name != "ghcr.io/a/b:1" || x.Stuck != 1 || x.Notice != "" {
			t.Errorf("an old image with a fix: %+v", x)
		}
	}
	if b := call(h, "GET", "/api/targets/3", "").Body.String(); !strings.Contains(b, `"notice":"The repository is archived."`) {
		t.Error("the page of the own image does not show the notice of its base:", b)
	}
	// Somebody builds an image with the same name.
	exec("UPDATE targets SET origin='local' WHERE id=1")
	if err := a.checkNotices(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n, err := row(a.db, "SELECT COUNT(*) n FROM image_notices"); err != nil || n["n"] != int64(1) {
		t.Error(n, err)
	}
}
