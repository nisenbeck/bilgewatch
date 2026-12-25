package server

import (
	"net/http/httptest"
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
