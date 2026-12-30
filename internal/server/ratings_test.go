package server

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"bilgewatch/internal/scan"
)

func TestVector(t *testing.T) {
	for s, want := range map[string]string{"CVSS:3.1/AV:L/AC:L/PR:L": "L", "CVSS:4.0/AV:N/AC:L": "N", "AV:X/AC:L": "", "": "", "CVSS:3.0/MAV:N/AC:L": ""} {
		if got := vectorOf(s); got != want {
			t.Errorf("%s: %q, want %q", s, got, want)
		}
	}
	if got := widest("", "L", "N"); got != "N" {
		t.Errorf("the widest vector is %q", got)
	}
	n := normalize(&scan.Report{Results: []scan.Result{{Class: "os-pkgs", Type: "debian", Vulns: []scan.Vuln{{VulnerabilityID: "CVE-1", PkgName: "x", Severity: "HIGH",
		CVSS: map[string]scan.CVSSScore{"nvd": {V3Vector: "CVSS:3.1/AV:L/AC:L"}, "redhat": {V40Vector: "CVSS:4.0/AV:P/AC:L"}}}}}}}, "")
	if n.Rules["CVE-1"].Vector != "L" {
		t.Errorf("rule: %+v", n.Rules["CVE-1"])
	}
}

func TestHostRating(t *testing.T) {
	a, _ := testApp(t)
	for _, q := range []string{
		`INSERT INTO targets(id,kind,name,image_name,running,exposed,first_seen,last_seen) VALUES(1,'image','web:1','',1,1,1,1),(2,'container','web','web:1',1,1,1,1),(5,'host','server','',0,0,1,1)`,
		"INSERT INTO reach VALUES(2,2,'')", "INSERT INTO rules(id,class,kev) VALUES('CVE-1','vuln',1)",
		"INSERT INTO findings(target_id,fp,class,rule,fixed,sev,first_seen,last_seen) VALUES(1,'a','vuln','CVE-1','2',4,1,1),(5,'a','vuln','CVE-1','2',4,1,1)",
	} {
		if _, err := a.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		list, err := a.issues("")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, x := range list {
			got = append(got, x.ID+":"+string(rune('0'+x.Sev)))
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("issues: %q, want %q", s, want)
		}
	}
	rate := func(id, body string) error {
		r := httptest.NewRequest("PUT", "/api/hosts/"+id+"/rating", strings.NewReader(body))
		r.SetPathValue("id", id)
		_, err := a.putRating(nil, r)
		return err
	}
	check("entry-2:4 host-5:3")
	for _, c := range [][2]string{{`{"exposure":"internet"}`, "entry-2:4 host-5:4"}, {`{"exposure":"internal"}`, "entry-2:3 host-5:2"}, {`{"exposure":"internal","weight":"high"}`, "entry-2:4 host-5:3"},
		{`{"exposure":"internal","weight":"low"}`, "entry-2:2 host-5:1"}, {`{}`, "entry-2:4 host-5:3"}} {
		if err := rate("0", c[0]); err != nil {
			t.Fatal(err)
		}
		check(c[1])
	}
	if rate("0", `{"weight":"x"}`) == nil || rate("7", `{}`) == nil {
		t.Error("a rating with a wrong value or for an unknown host must fail")
	}
	// A problem that needs a program on the system gives no way in. But the host still needs the update.
	if _, err := a.db.Exec("INSERT INTO vectors VALUES('CVE-1','L')"); err != nil {
		t.Fatal(err)
	}
	check("host-5:3")
}

// A host uses the rating of its group, and a group uses the one above, until one of them has its own answer.
func TestGroupRating(t *testing.T) {
	a, do := groupApp(t)
	check := func(id int64, exposure, weight string) {
		t.Helper()
		all, err := a.ratings()
		if err != nil {
			t.Fatal(err)
		}
		if got := all[id]; got.Exposure != exposure || got.Weight != weight {
			t.Errorf("host %d: %+v, want %s %s", id, got, exposure, weight)
		}
	}
	do("POST", "/api/groups", `{"name":"Customer A","weight":"high"}`, 200)
	do("POST", "/api/groups", `{"name":"Cloud","parent":1,"exposure":"internet"}`, 200)
	do("POST", "/api/groups", `{"name":"Test","parent":2,"weight":"none"}`, 200)
	do("POST", "/api/groups", `{"name":"x","weight":"internet"}`, 400)
	do("PATCH", "/api/groups/1", `{"name":"Customer A","exposure":"x"}`, 400)
	check(1, "", "")
	do("PUT", "/api/hosts/1/labels", `{"group":2}`, 200)
	do("PUT", "/api/hosts/0/labels", `{"group":3}`, 200)
	check(1, "internet", "high")
	check(0, "internet", "none") // "none" stops the search at this group.
	do("PUT", "/api/hosts/1/rating", `{"exposure":"none","weight":"low"}`, 200)
	check(1, "none", "low")
	if sev, why := (hostRating{"none", "none"}).rate("host", sevHigh); sev != sevHigh || why != "" {
		t.Error("none must have no effect", sev, why)
	}
	do("PUT", "/api/hosts/1/rating", `{}`, 200)
	check(1, "internet", "high")
	do("PATCH", "/api/groups/2", `{"name":"Cloud","parent":1,"exposure":"internal"}`, 200)
	check(1, "internal", "high")
	do("DELETE", "/api/groups/2", "", 200) // The host moves up.
	check(1, "", "high")
	var n int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM audit WHERE detail='Customer A / Cloud, now Customer A / Cloud, access: internal, importance: not set'").Scan(&n); err != nil || n != 1 {
		t.Error("the audit log does not have the rating", n, err)
	}
	if s := do("GET", "/api/status", "", 200); !strings.Contains(s, `"weight":"high"`) {
		t.Error(s)
	}
}

// Groups and ratings from before this step stay, and a group starts without a rating.
func TestGroupRatingStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	steps := dbSteps
	defer func() { dbSteps = steps }()
	dbSteps = steps[:3]
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO host_groups(id,parent_id,name) VALUES(1,0,'Customer A'),(2,1,'Cloud'); INSERT INTO group_hosts VALUES(0,2),(5,2); INSERT INTO host_ratings VALUES(5,'internet','')"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	dbSteps = steps
	if db, err = openDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all, err := (&App{db: db}).ratings()
	if err != nil || all[5] != (hostRating{"internet", ""}) || all[0] != (hostRating{}) {
		t.Error(all, err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM host_groups WHERE exposure='' AND weight=''").Scan(&n); err != nil || n != 2 {
		t.Error(n, err)
	}
}
