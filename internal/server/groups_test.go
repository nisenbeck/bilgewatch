package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func groupApp(t *testing.T) (*App, func(method, path, body string, want int) string) {
	a, h := testApp(t)
	a.cfg.HostLabel = "main"
	if _, err := a.db.Exec(`INSERT INTO hosts(id,name,hostname,token,ip,code_by,enrolled_at,accepted_at,state) VALUES(1,'a','a','t1','192.0.2.1','nico',1,1,'active'),(2,'b','b','t2','192.0.2.2','nico',1,1,'active'),(3,'c','c','t3','192.0.2.3','nico',1,0,'pending');
		INSERT INTO targets(id,kind,name,host_id,present,in_use,first_seen,last_seen) VALUES(100,'host','main',0,1,1,1,1),(101,'host','a',1,1,1,1,1),(102,'host','b',2,1,1,1,1)`); err != nil {
		t.Fatal(err)
	}
	return a, func(method, path, body string, want int) string {
		t.Helper()
		w := call(h, method, path, body)
		if w.Code != want {
			t.Fatalf("%s %s %s: %d %s", method, path, body, w.Code, w.Body)
		}
		return w.Body.String()
	}
}

func TestGroups(t *testing.T) {
	a, do := groupApp(t)
	for i, g := range []string{`{"name":" Customer  A "}`, `{"name":"Cloud","parent":1}`, `{"name":"Provider","parent":2}`, `{"name":"Customer B"}`, `{"name":"Cloud","parent":4}`} {
		if got := do("POST", "/api/groups", g, 200); !strings.Contains(got, fmt.Sprint(i+1)) {
			t.Fatal(got)
		}
	}
	for _, g := range []string{`{"name":"cloud","parent":1}`, `{"name":""}`, `{"name":"a,b"}`, `{"name":"a\u202eb"}`, `{"name":"x","parent":99}`, `{"name":"` + strings.Repeat("x", 61) + `"}`} {
		do("POST", "/api/groups", g, 400)
	}
	do("PATCH", "/api/groups/1", `{"name":"Customer A","parent":3}`, 400) // Below itself
	do("PATCH", "/api/groups/1", `{"name":"Customer A","parent":1}`, 400)
	do("PATCH", "/api/groups/99", `{"name":"x"}`, 404)
	do("PUT", "/api/hosts/0/labels", `{"group":4,"tags":["intranet"]}`, 200)
	do("PUT", "/api/hosts/1/labels", `{"group":3,"tags":["web server","Extranet","extranet"]}`, 200)
	do("PUT", "/api/hosts/2/labels", `{"group":2,"tags":["extranet"]}`, 200)
	do("PUT", "/api/hosts/3/labels", `{"group":2}`, 404) // Nobody accepted this host.
	do("PUT", "/api/hosts/1/labels", `{"group":99}`, 400)
	do("PUT", "/api/hosts/1/labels", `{"group":3,"tags":["a,b"]}`, 400)

	tag := func(name string) (id int64) {
		if err := a.db.QueryRow("SELECT id FROM tags WHERE name=?", name).Scan(&id); err != nil {
			t.Fatal(name, err)
		}
		return id
	}
	names := func(host string, tags ...int64) string {
		t.Helper()
		var l []struct{ Name string }
		q := url.Values{"host": {host}, "tag": {strings.Trim(strings.ReplaceAll(fmt.Sprint(tags), " ", ","), "[]")}}
		if err := json.Unmarshal([]byte(do("GET", "/api/targets?"+q.Encode(), "", 200)), &l); err != nil {
			t.Fatal(err)
		}
		s := ""
		for _, x := range l {
			s += x.Name + " "
		}
		return strings.TrimSpace(s)
	}
	for _, x := range []struct{ got, want string }{
		{names(""), "a b main"}, {names("0"), "main"}, {names("1"), "a"}, {names("g1"), "a b"}, {names("g3"), "a"}, {names("g4"), "main"}, {names("g5"), ""}, {names("g99"), ""},
		{names("", tag("extranet")), "a b"}, {names("", tag("extranet"), tag("web server")), "a"}, {names("g2", tag("intranet")), ""}, {names("g1) OR (1=1"), ""}, {names("x"), ""}, {names("1,2"), ""},
	} {
		if x.got != x.want {
			t.Errorf("%q, want %q", x.got, x.want)
		}
	}
	// Each page with a filter must understand groups and tags.
	for _, p := range []string{"status", "summary", "targets", "issues", "findings", "findings.csv", "packages", "cis", "scans", "actions", "actions?tab=cleanup", "hosts", "updates", "graph?cve=CVE-1", "ignores", "exclusions"} {
		sep := "?"
		if strings.Contains(p, "?") {
			sep = "&"
		}
		do("GET", "/api/"+p+sep+"scope=in_use&host=g1&tag="+fmt.Sprint(tag("extranet")), "", 200)
	}
	// The trend of a group is the sum of its hosts.
	if _, err := a.db.Exec("INSERT INTO snapshots VALUES('2026-01-01','all@0',1,0,0,0,0),('2026-01-01','all@1',10,0,0,0,0),('2026-01-01','all@2',100,0,0,0,0),('2026-01-01','all',111,0,0,0,0)"); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{"": `"critical":111`, "?host=g1": `"critical":110`, "?host=2": `"critical":100`} {
		if s := do("GET", "/api/summary"+q, "", 200); !strings.Contains(s, want) {
			t.Errorf("%q: no %s in %s", q, want, s)
		}
	}

	// The hosts and the groups move up. One of these groups can have the same name.
	do("PATCH", "/api/groups/3", `{"name":"Cloud","parent":2}`, 200)
	do("DELETE", "/api/groups/2", "", 200)
	if names("g1") != "a b" || names("g3") != "a" {
		t.Error("the hosts of a deleted group are lost")
	}
	do("POST", "/api/groups", `{"name":"customer b","parent":1}`, 200)
	do("DELETE", "/api/groups/1", "", 400) // There is already a group "Customer B" at the top.
	if names("g1") != "a b" {
		t.Error("a refused change must change nothing")
	}
	// A deleted host leaves nothing, and a tag without a host goes away.
	do("DELETE", "/api/hosts/1", "", 200)
	var n int
	if err := a.db.QueryRow("SELECT (SELECT COUNT(*) FROM group_hosts WHERE host_id=1)+(SELECT COUNT(*) FROM host_tags WHERE host_id=1)+(SELECT COUNT(*) FROM tags WHERE name='web server')").Scan(&n); err != nil || n != 0 {
		t.Error(err, n)
	}
	var detail string
	if err := a.db.QueryRow("SELECT detail FROM audit WHERE action='Group and tags of a host changed' AND detail LIKE 'a:%'").Scan(&detail); err != nil || !strings.HasPrefix(detail, "a: group: Customer A / Cloud / Provider, tags: ") {
		t.Error(err, detail)
	}
}

// The hosts, their ratings and their findings of version 1.2 stay.
func TestGroupStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	steps := dbSteps
	defer func() { dbSteps = steps }()
	dbSteps = steps[:1]
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO hosts(id,name,hostname,token,ip,code_by,enrolled_at) VALUES(5,'a','a','t','192.0.2.1','nico',1); INSERT INTO host_ratings VALUES(5,'internet','high');
		INSERT INTO targets(id,kind,name,host_id,first_seen,last_seen) VALUES(1,'host','a',5,1,1); INSERT INTO findings(target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(1,'x','vuln','CVE-1',3,1,1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	dbSteps = steps
	if db, err = openDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow("SELECT h.name||r.exposure||r.weight||f.rule||(SELECT COUNT(*) FROM host_groups)||(SELECT COUNT(*) FROM tags) FROM hosts h JOIN host_ratings r ON r.host_id=h.id JOIN targets t ON t.host_id=h.id JOIN findings f ON f.target_id=t.id").Scan(&got); err != nil || got != "ainternethighCVE-100" {
		t.Error(err, got)
	}
}
