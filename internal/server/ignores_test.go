package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func ignoreApp(t *testing.T) (*App, func(string, string, string, int) string, func() string) {
	t.Helper()
	a, h := testApp(t)
	exec := func(q string) {
		t.Helper()
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'host','web1',1,1),(2,'host','web2',1,1),(3,'image','app:1',1,1)`)
	exec(`INSERT INTO rules(id,class,kev,epss) VALUES('CVE-1','vuln',0,0),('CVE-2','vuln',0,0),('CVE-3','vuln',1,0),('CVE-4','vuln',0,0),('private-key','secret',0,0)`)
	exec(`INSERT INTO findings(id,target_id,fp,class,rule,pkg,eco,installed,location,sev,first_seen,last_seen) VALUES
		(1,1,'1','vuln','CVE-1','php7.4','ubuntu','7.4.33-14+deb.sury.org+1','',3,1,1),
		(2,1,'2','vuln','CVE-2','php8.1','ubuntu','8.1.30-1+deb.sury.org+1','',3,1,1),
		(3,1,'3','vuln','CVE-3','php7.4','ubuntu','7.4.33-14+deb.sury.org+1','',3,1,1),
		(4,2,'4','vuln','CVE-1','php7.4','ubuntu','7.4.33-14+deb.sury.org+1','',3,1,1),
		(5,3,'5','vuln','CVE-1','php','binary','7.4.33','usr/local/bin/php',3,1,1),
		(6,3,'6','vuln','CVE-2','php','binary','7.40.1','opt/php',3,1,1),
		(7,3,'7','vuln','CVE-4','php','binary','7.4.33, 8.1.2','srv/php',3,1,1),
		(8,3,'8','secret','private-key','','','','/a.key',3,1,1)`)
	open := func() string {
		t.Helper()
		var s string
		if err := a.db.QueryRow("SELECT COALESCE(GROUP_CONCAT(id,' '),'') FROM (SELECT id FROM findings WHERE ignore_id=0 AND resolved_at=0 ORDER BY id)").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	return a, func(method, path, body string, code int) string {
		t.Helper()
		w := call(h, method, path, body)
		if w.Code != code {
			t.Fatalf("%s %s %s: %d %s", method, path, body, w.Code, w.Body)
		}
		return w.Body.String()
	}, open
}

func TestIgnorePackage(t *testing.T) {
	a, api, open := ignoreApp(t)
	for _, b := range []string{`{"pkg":"php7.4","reason":"x"}`, `{"pkg":"php7.4","reason":"x","days":400}`, `{"pkg":"php7.4","reason":"","days":30}`, `{"reason":"x","days":30}`, `{"rule":"os-eol","target":2,"reason":"x"}`, `{"rule":"CVE-1","target":-1,"reason":"x"}`, `{"pkg":"php","version":"7.%","reason":"x","days":30}`} {
		api("POST", "/api/ignores", b, 400)
	}
	if s := api("GET", "/api/ignores/preview?pkg=php7.4&eco=system&target=1", "", 200); s != `{"findings":1,"targets":1,"urgent":1}`+"\n" {
		t.Error(s)
	}
	api("POST", "/api/ignores", `{"pkg":"php7.4","eco":"system","target":1,"reason":"old shop","days":90}`, 200)
	api("POST", "/api/ignores", `{"pkg":"php7.4","eco":"system","target":1,"reason":"again","days":90}`, 409)
	if got := open(); got != "2 3 4 5 6 7 8" { // CVE-3 has known attacks.
		t.Error(got)
	}
	// A CVE that comes later is also accepted, until attacks are known.
	a.db.Exec("INSERT INTO findings(id,target_id,fp,class,rule,pkg,eco,installed,sev,first_seen,last_seen) VALUES(9,1,'9','vuln','CVE-4','php7.4','ubuntu','7.4.33-14',4,1,1)")
	if err := applyIgnores(a.db, 0); err != nil || open() != "2 3 4 5 6 7 8" {
		t.Error(err, open())
	}
	a.db.Exec("UPDATE rules SET kev=1 WHERE id='CVE-4'")
	if err := applyIgnores(a.db, 0); err != nil || open() != "2 3 4 5 6 7 8 9" {
		t.Error(err, open())
	}
	// The user can accept this one separately.
	api("POST", "/api/ignores", `{"rule":"CVE-4","target":1,"reason":"x","days":0}`, 200)
	if got := open(); got != "2 3 4 5 6 7 8" {
		t.Error(got)
	}
	a.db.Exec("UPDATE ignores SET expires_at=1")
	if err := applyIgnores(a.db, 0); err != nil || open() != "1 2 3 4 5 6 7 8 9" {
		t.Error(err, open())
	}
	var detail string
	a.db.QueryRow("SELECT detail FROM audit WHERE action='Exception added' ORDER BY id LIMIT 1").Scan(&detail)
	if !strings.HasPrefix(detail, "All vulnerabilities of php7.4 for web1, until ") {
		t.Error(detail)
	}
}

func TestIgnoreVersion(t *testing.T) {
	_, api, open := ignoreApp(t)
	api("POST", "/api/ignores", `{"pkg":"php","eco":"binary","version":"7.4","reason":"x","days":30}`, 200)
	if got := open(); got != "1 2 3 4 6 7 8" { // Not 7.40, and not a finding that is also in 8.1.
		t.Error(got)
	}
	api("POST", "/api/ignores", `{"pkg":"php","eco":"system","reason":"x","days":30}`, 200)
	if got := open(); got != "1 2 3 4 6 7 8" {
		t.Error("a program is not a package of the system", got)
	}
}

func TestIgnoreFilter(t *testing.T) {
	a, api, open := ignoreApp(t)
	post := func(filter string, n int, urgent bool, code int) string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"filter": filter, "number": n, "urgent": urgent, "reason": "test", "days": 30})
		return api("POST", "/api/ignores", string(b), code)
	}
	post("target=1", 2, false, 409)
	post("state=resolved", 0, false, 400)
	post("state=nothing", 0, false, 400)
	post("target=1&sev=3&page=1&"+url.Values{"q": {"php"}}.Encode(), 3, false, 200)
	if got := open(); got != "3 4 5 6 7 8" {
		t.Error(got)
	}
	post("class=secret", 1, false, 200) // Each type of finding is possible.
	if got := open(); got != "3 4 5 6 7" {
		t.Error(got)
	}
	post("kev=1", 1, false, 400)
	post("kev=1", 1, true, 200)
	var list []struct{ ID, Batch int64 }
	json.Unmarshal([]byte(api("GET", "/api/ignores", "", 200)), &list)
	if len(list) != 4 || list[2].Batch != list[3].Batch || list[1].Batch == list[2].Batch {
		t.Fatal(list)
	}
	if s := api("GET", "/api/status", "", 200); !strings.Contains(s, `"exceptions":3`) {
		t.Error(s)
	}
	api("DELETE", fmt.Sprintf("/api/ignores/%d?batch=1", list[3].Batch), "", 200)
	api("DELETE", fmt.Sprintf("/api/ignores/%d?batch=1", list[3].Batch), "", 404)
	if got := open(); got != "1 2 4 5 6 7" {
		t.Error(got)
	}
	// Findings that come later stay open.
	a.db.Exec("INSERT INTO findings(id,target_id,fp,class,rule,location,sev,first_seen,last_seen) VALUES(9,3,'9','secret','private-key','/new.key',3,1,1)")
	if err := applyIgnores(a.db, 0); err != nil || open() != "1 2 4 5 6 7 9" {
		t.Error(err, open())
	}
}

func TestIgnoreEOL(t *testing.T) {
	a, api, _ := ignoreApp(t)
	a.db.Exec("UPDATE targets SET eol=1 WHERE id=2; INSERT INTO lifecycles VALUES('php','7.4','2022-11-28','7.4.33'),('php','8.1','2025-12-31','8.1.34')")
	a.db.Exec("INSERT INTO target_products(target_id,name,version,product,cycle) VALUES(1,'php7.4','1:7.4.33-14','php','7.4'),(1,'php8.1','8.1.30-1','php','8.1'),(3,'php','7.4.33','php','7.4')")
	a.db.Exec("INSERT INTO targets(id,kind,name,image_name,running,exposed,first_seen,last_seen) VALUES(4,'container','app','app:1',1,1,1,1)")
	eol := func() string {
		t.Helper()
		var s string
		if err := a.db.QueryRow("SELECT COALESCE(GROUP_CONCAT(id,' '),'') FROM (SELECT t.id FROM targets t WHERE " + eolPast + " ORDER BY t.id)").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := eol(); got != "1 2 3" {
		t.Error(got)
	}
	api("POST", "/api/ignores", `{"pkg":"php7.4","version":"7.4","target":1,"reason":"x","days":30}`, 200)
	if got := eol(); got != "1 2 3" { // PHP 8.1 is also old.
		t.Error(got)
	}
	api("POST", "/api/ignores", `{"pkg":"php8.1","target":1,"reason":"x","days":30}`, 200)
	api("POST", "/api/ignores", `{"rule":"os-eol","target":2,"reason":"x","days":30}`, 200)
	if got := eol(); got != "3" {
		t.Error(got)
	}
	if s := api("GET", "/api/issues", "", 200); !strings.Contains(s, "End of life") {
		t.Error(s)
	}
	api("POST", "/api/ignores", `{"pkg":"php","version":"7.4","reason":"x","days":30}`, 200)
	if s := api("GET", "/api/issues", "", 200); eol() != "" || strings.Contains(s, "End of life") {
		t.Error(eol(), s)
	}
	if s := api("GET", "/api/actions", "", 200); strings.Count(s, `"accepted":1`) != 4 {
		t.Error("the list must show accepted software", s)
	}
}

// A package of the system and a program can have the same name, and one of them can be urgent.
func TestIgnoreExact(t *testing.T) {
	a, api, open := ignoreApp(t)
	a.db.Exec(`DELETE FROM findings; UPDATE rules SET epss=0.5 WHERE id='CVE-1';
		INSERT INTO findings(id,target_id,fp,class,rule,pkg,eco,installed,location,sev,first_seen,last_seen) VALUES(1,3,'1','vuln','CVE-1','redis','debian','7','',2,1,1),(2,3,'2','vuln','CVE-1','redis','binary','7','redis-server',4,1,1)`)
	api("POST", "/api/ignores", `{"filter":"target=3","number":2,"reason":"x","days":30}`, 200)
	if got := open(); got != "2" {
		t.Error(got)
	}
	a.db.Exec("INSERT INTO rules(id,class) VALUES('IOC-001','compromise'); INSERT INTO findings(id,target_id,fp,class,rule,pkg,sev,first_seen,last_seen) VALUES(3,2,'3','compromise','IOC-001','/tmp/x',2,1,1)")
	api("POST", "/api/ignores", `{"filter":"target=2","number":1,"reason":"x","days":30}`, 400) // A sign of an attack
	a.db.Exec("DELETE FROM findings WHERE id=3")
	// Attacks on the accepted vulnerability become known.
	a.db.Exec("UPDATE rules SET kev=1 WHERE id='CVE-1'")
	if err := applyIgnores(a.db, 0); err != nil || open() != "1 2" {
		t.Error(err, open())
	}
	api("POST", "/api/ignores", `{"filter":"target=3","number":2,"urgent":true,"reason":"x","days":30}`, 200)
	if got := open(); got != "" {
		t.Error(got)
	}
	a.db.Exec("UPDATE ignores SET expires_at=5")
	a.db.Exec("DELETE FROM audit")
	if err := a.endBatches(10); err != nil {
		t.Fatal(err)
	}
	var n, left int
	if a.db.QueryRow("SELECT (SELECT COUNT(*) FROM audit),(SELECT COUNT(*) FROM ignores)").Scan(&n, &left); n != 2 || left != 0 {
		t.Error("one entry for each form:", n, left)
	}
}

func TestIgnoreEOLOfPackage(t *testing.T) {
	a, api, _ := ignoreApp(t)
	a.db.Exec("INSERT INTO lifecycles VALUES('redis','6.2','2024-01-01','6.2.9'),('traefik','2.10','2024-01-01','2.10.9')")
	a.db.Exec("INSERT INTO target_products(target_id,name,version,product,cycle,eco) VALUES(1,'redis','6.2.1','redis','6.2','system'),(2,'redis','6.2.1','redis','6.2','binary'),(3,'traefik','v2.10.4','traefik','2.10','binary')")
	api("POST", "/api/ignores", `{"pkg":"redis","eco":"system","reason":"x","days":30}`, 200)
	api("POST", "/api/ignores", `{"pkg":"traefik","eco":"binary","version":"2.10","reason":"x","days":30}`, 200)
	var got string
	if err := a.db.QueryRow("SELECT GROUP_CONCAT(t.id) FROM targets t WHERE " + eolPast).Scan(&got); err != nil || got != "2" {
		t.Error(err, got)
	}
}

// Without its dates, a product never shows as end of life.
func TestAllProducts(t *testing.T) {
	all := allProducts()
	for _, p := range append(slices.Collect(maps.Values(makerProducts)), "php", "nodejs", "redis") {
		if !slices.Contains(all, p) {
			t.Error(p)
		}
	}
}

// The exceptions of version 1.1 do the same after the update.
func TestIgnoreStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	steps := dbSteps
	defer func() { dbSteps = steps }()
	dbSteps = nil
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'image','a',1,1); INSERT INTO rules(id,class) VALUES('CVE-1','vuln'),('CVE-2','vuln');
		INSERT INTO ignores(id,rule,pkg,target_id,reason,created_by,created_at,expires_at) VALUES(7,'CVE-1','ssl',1,'known','nico',5,0);
		INSERT INTO findings(id,target_id,fp,class,rule,pkg,sev,first_seen,last_seen,ignore_id) VALUES(1,1,'x','vuln','CVE-1','ssl',3,1,1,7),(2,1,'y','vuln','CVE-2','ssl',3,1,1,0)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	dbSteps = steps
	if db, err = openDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := applyIgnores(db, 0); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := db.QueryRow("SELECT (SELECT GROUP_CONCAT(id||':'||ignore_id) FROM (SELECT * FROM findings ORDER BY id))||' '||rule||pkg||target_id||reason||created_by||created_at||version||eco||batch FROM ignores").Scan(&got); err != nil || got != "1:7,2:0 CVE-1ssl1knownnico50" {
		t.Error(err, got)
	}
}
