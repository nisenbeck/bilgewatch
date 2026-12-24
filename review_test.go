package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The tests in this file are for problems that the reviews of the agents found.

// Small uploads must not make very large objects.
func TestManyValues(t *testing.T) {
	bomb := strings.Repeat("{},", 500000) + "{}"
	var rep agentReport
	if json.Unmarshal([]byte(`{"inventory":{"Containers":[`+bomb+`]}}`), &rep) == nil {
		t.Error("a report with too many containers")
	}
	var im imageReport
	if json.Unmarshal([]byte(`{"checks":[`+bomb+`]}`), &im) == nil || json.Unmarshal([]byte(`{"meta":{"DiffIDs":[`+strings.Repeat(`"",`, 60000)+`""]}}`), &im) == nil {
		t.Error("an image with too many values")
	}
	if manyValues([]byte(`{"a":"{,[\",,","b":[1]}`), 4) || !manyValues([]byte(`[1,2,3]`), 2) {
		t.Error("the text in quotes does not count")
	}
	if json.Unmarshal([]byte(`{"image_id":"x","checks":[]}`), &im) != nil || im.Checks == nil || im.ImageID != "x" {
		t.Error("an empty list is not a missing list:", im)
	}
}

func TestChecksOfOtherHosts(t *testing.T) {
	image := func(c rResult) imageReport {
		r := testImage(idA)
		r.Checks = []rResult{c}
		return r
	}
	good := image(rResult{Target: "app", Class: "secret", Secrets: []rSecret{{RuleID: "private-key", Severity: "HIGH", Match: "geheim"}}, Misconfs: []rMisconf{{ID: "DS-0002", PrimaryURL: "https://evil.example/"}}})
	if err := good.check(); err != nil || good.Checks[0].Secrets[0].Match != "" || good.Checks[0].Misconfs[0].PrimaryURL != "" {
		t.Error(err, good.Checks)
	}
	for name, c := range map[string]rResult{
		"CVE as a secret":  {Secrets: []rSecret{{RuleID: "CVE-2026-1"}}},
		"CVE as a setting": {Misconfs: []rMisconf{{ID: "CVE-2026-12345"}}},
		"packages":         {Packages: []rPackage{{Name: "x"}}},
		"vulnerabilities":  {Vulns: []rVuln{{VulnerabilityID: "CVE-2026-1"}}},
		"too many":         {Secrets: make([]rSecret, 5001)},
	} {
		r := image(c)
		if r.check() == nil {
			t.Error(name)
		}
	}
}

func TestHideValues(t *testing.T) {
	for in, want := range map[string]string{
		"/bin/sh -c #(nop)  ENV A=geheim B=geheim":             "/bin/sh -c #(nop)  ENV A=***",
		"ENV DB_PASSWORD=geheim PLAIN=geheim":                  "ENV DB_PASSWORD=***",
		"LABEL a.b=geheim c=geheim":                            "LABEL a.b=***",
		"ENV KEY geheim":                                       "ENV KEY=***",
		"|2 A=geheim B=geheim /bin/sh -c apk add curl":         "|2 *** /bin/sh -c apk add curl",
		"RUN |1 A=geheim x /bin/sh -c make # buildkit":         "RUN |1 *** /bin/sh -c make # buildkit",
		"RUN curl -u me:geheim https://a:geheim@b.example/x":   "RUN curl -u me:*** https://***@b.example/x",
		"RUN x --token geheim --password=geheim":               "RUN x --token *** --password=***",
		`RUN curl -H "Authorization: Bearer geheim" https://x`: `RUN curl -H "Authorization: Bearer ***" https://x`,
		`RUN DB_PASS="ge heim" AWS_ACCESS_KEY_ID=geheim run`:   `RUN DB_PASS=*** AWS_ACCESS_KEY_ID=*** run`,
		"RUN useradd -u 1000 --user-group x && su --user x":    "RUN useradd -u 1000 --user-group x && su --user x",
		"COPY file:abc in /app":                                "COPY file:abc in /app",
	} {
		got := hideValues(in)
		if want != "" && got != want || strings.Contains(got, "heim") {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// If Docker stops, the images stay. If Docker goes away and comes back, the agent sends all lists again.
func TestDockerComesBack(t *testing.T) {
	x := hostsApp(t)
	im := imageTarget{Name: "app:1", ImageID: idA, Containers: []containerRef{{Name: "web", State: "running"}}}
	auth := x.dockerHost(tokenA, "web1", im)
	x.send("/v1/image", packed(testImage(idA)), 200, auth...)
	r := testReport(dpkg)
	r.Docker, r.DockerError = true, "stopped"
	report := func(r agentReport) {
		x.ingest.last = map[string]time.Time{}
		x.send("/v1/report", packed(r), 200, auth...)
	}
	report(r)
	if rep, err := x.a.hostReport(1); err != nil || rep.Inventory == nil || len(rep.Inventory.Images) != 1 {
		t.Error("the report lost the images:", err)
	}
	if _, err := x.a.hostImage(1, idA); err != nil {
		t.Error("the list must stay:", err)
	}
	report(testReport(dpkg))
	x.a.db.Exec("UPDATE scans SET status='failed'")
	x.a.db.Exec("UPDATE targets SET tried_image_id=image_id,last_scan_at=1")
	report(dockerReport(im))
	waits := func() int {
		return x.count("SELECT COUNT(*) FROM scans s JOIN targets t ON t.id=s.target_id WHERE t.kind='image' AND s.status='queued'")
	}
	id := x.count("SELECT id FROM targets WHERE kind='image'")
	if waits() != 0 {
		t.Error("the list is missing, so a scan is not possible")
	}
	if s := x.admin("POST", "/api/scans", `{"target":`+itoa(id)+`}`, 400); !strings.Contains(s, "did not send") {
		t.Error(s)
	}
	x.send("/v1/image", packed(testImage(idA)), 200, auth...)
	if waits() != 1 {
		t.Error("the list is here again, but there is no scan")
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// After a restore, a number can belong to a different host. Its old files must not count.
func TestFilesOfADifferentHost(t *testing.T) {
	x := hostsApp(t)
	auth := x.dockerHost(tokenA, "web1", imageTarget{Name: "app:1", ImageID: idA})
	x.send("/v1/image", packed(testImage(idA)), 200, auth...)
	x.a.db.Exec("UPDATE hosts SET token='other'")
	if _, err := x.a.hostReport(1); !errors.Is(err, errNoReport) {
		t.Error(err)
	}
	if _, err := x.a.hostImage(1, idA); !errors.Is(err, errNoContents) {
		t.Error(err)
	}
}

func TestDeletedHostLeavesNothing(t *testing.T) {
	x := hostsApp(t)
	x.dockerHost(tokenA, "web1", imageTarget{Name: "app:1", ImageID: idA})
	os.MkdirAll(filepath.Join(x.a.cfg.DataDir, "reports"), 0o700)
	id := int64(x.count("SELECT id FROM targets WHERE kind='image'"))
	os.WriteFile(x.a.reportPath(id), nil, 0o600)
	x.admin("DELETE", "/api/hosts/1", "", 200)
	if _, err := os.Stat(x.a.reportPath(id)); err == nil {
		t.Error("the report is still here")
	}
	x.a.db.Exec("INSERT INTO targets(kind,name,first_seen,last_seen) VALUES('image','new:1',1,1)")
	if n := x.count("SELECT MAX(id) FROM targets"); int64(n) <= id {
		t.Error("a new target got the number of a deleted one")
	}
}

// The folder of the ingest cannot send data for this server, and the local folder cannot send data for others.
func TestLocalFolder(t *testing.T) {
	x := hostsApp(t)
	x.dockerHost(tokenA, "web1", imageTarget{Name: "app:1", ImageID: idA})
	rep := dockerReport(imageTarget{Name: "local:1", ImageID: idB})
	put := func(dir, name string, v any) {
		os.MkdirAll(dir, 0o700)
		b, _ := json.Marshal(v)
		os.WriteFile(filepath.Join(dir, name), b, 0o600)
		x.a.readSpool(dir, dir == x.a.cfg.LocalIn)
	}
	put(x.a.cfg.AgentIn, "report-0.json", rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=0"); n != 0 {
		t.Error("the ingest changed the data of this server")
	}
	other := rep
	other.Token = hashOf(tokenA)
	put(x.a.cfg.LocalIn, "report-1.json", other)
	put(x.a.cfg.LocalIn, "enroll-"+strings.Repeat("a", 64)+".json", rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE name='local:1'") + x.count("SELECT COUNT(*) FROM hosts") - 1; n != 0 {
		t.Error("the local folder changed other hosts")
	}
	rep.Dirs = []imageTarget{{Name: "Büro App", ImageID: idA}}
	put(x.a.cfg.LocalIn, "report-0.json", rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=0 AND present=1"); n != 4 {
		t.Error("host, image, container and directory:", n)
	}
	id := x.count("SELECT id FROM targets WHERE kind='dir'")
	list := testImage(idA)
	put(x.a.cfg.LocalIn, "image-0-"+strings.Repeat("A", 26)+".json", list)
	if n := x.count("SELECT COUNT(*) FROM scans WHERE target_id=?", id); n != 1 {
		t.Error("the directory has no scan:", n)
	}
	// Another name of the host, and then no files of the host.
	x.a.cfg.HostLabel = "new-name"
	put(x.a.cfg.LocalIn, "report-0.json", rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=0 AND kind='host' AND present=1 AND name='new-name'"); n != 1 {
		t.Error("the new name of the host is missing")
	}
	rep.Files, rep.Dirs = nil, nil
	put(x.a.cfg.LocalIn, "report-0.json", rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=0 AND kind IN('host','dir') AND present=1"); n != 0 {
		t.Error("the host is optional:", n)
	}
	if n := x.count("SELECT COUNT(*) FROM targets WHERE host_id=1 AND present=1"); n != 3 {
		t.Error("the other host changed:", n)
	}
}

// The registries of other hosts must not make Bilgewatch ask each address that a host sends.
func TestKnownRegistries(t *testing.T) {
	x := hostsApp(t)
	x.a.db.Exec("INSERT INTO targets(kind,name,origin,first_seen,last_seen,present) VALUES('image','quay.io/a/b:1','registry',1,1,1)")
	x.a.db.Exec("INSERT INTO targets(kind,name,origin,host_id,first_seen,last_seen,present) VALUES('image','evil.example/a:1','registry',1,1,1,1)")
	known, err := x.a.knownRegistries()
	if err != nil || !known["docker.io"] || !known["quay.io"] || known["evil.example"] {
		t.Error(err, known)
	}
}

func TestRefusedMessage(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.admin("PATCH", "/api/hosts/1", `{"accept":true}`, 200)
	auth := func(ip string) []string { return []string{"Authorization", "Bearer " + tokenA, "X-Real-IP", ip} }
	x.send("/v1/report", goodList(dpkg), 400, "Authorization", "Bearer "+tokenA)
	x.send("/v1/report", goodList(dpkg), 403, auth("198.51.100.1")...)
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth("192.0.2.7")...)
	if x.count("SELECT COUNT(*) FROM hosts WHERE refused_ip<>''") != 1 {
		t.Error("a good report must not remove the message")
	}
	x.ingest.last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 403, auth("198.51.100.2")...)
	n := 0
	for _, e := range entries(t, x.a) {
		if e["action"] == "Report refused" {
			n++
		}
	}
	if n != 1 {
		t.Error("entries in the audit log:", n)
	}
	x.admin("PATCH", "/api/hosts/1", `{"forget":true}`, 200)
	if x.count("SELECT COUNT(*) FROM hosts WHERE refused_ip<>''") != 0 {
		t.Error("the message is still here")
	}
}

func TestAgentsOff(t *testing.T) {
	x := hostsApp(t)
	x.enroll(tokenA, "192.0.2.7", "web1")
	x.a.cfg.AgentURL = ""
	if err := x.a.writeAuth(); err != nil {
		t.Fatal(err)
	}
	x.send("/v1/report", goodList(dpkg), 401, "Authorization", "Bearer "+tokenA, "X-Real-IP", "192.0.2.7")
	if p, _ := x.a.problems(0); !slices.ContainsFunc(p, func(p problem) bool { return strings.Contains(p.Text, "Agents are off") }) {
		t.Error(p)
	}
}

// An error of a scanner is slow and comes again, so the agent waits. A full disk can have space again soon.
func TestAgentFailures(t *testing.T) {
	if f := failed(listError{errors.New("x")}); f.again() {
		t.Error("the agent must wait after an error of a scanner")
	}
	if f := failed(refused{400, "x"}); f.again() {
		t.Error("the agent must wait if Bilgewatch refused the list")
	}
	if f := failed(errDiskFull); !f.again() {
		t.Error("the agent must try again in the next run")
	}
	f := failed(listError{errors.New("x")})
	if f.Version = "0-old"; !f.again() {
		t.Error("a new scanner can have a different result")
	}
}

// If Bilgewatch refuses one image, the others must arrive.
func TestOneBadImage(t *testing.T) {
	d := t.TempDir()
	var got []string
	cl := &http.Client{Transport: roundTrip(func(r *http.Request) int {
		got = append(got, r.URL.Path)
		if len(got) == 1 {
			return 400
		}
		return 200
	})}
	g := &agent{app: &App{cfg: Config{DataDir: d}}, url: "https://x", cl: cl, pause: time.Millisecond}
	g.state = sentState{Images: map[string]int64{}, Failed: map[string]failure{}}
	os.MkdirAll(d+"/images", 0o700)
	os.WriteFile(d+"/tools.txt", []byte(agentVersion()), 0o600)
	rep := agentReport{Docker: true, Inventory: &inventory{}}
	for _, id := range []string{idA, idB} {
		if err := g.keepList(testImage(id)); err != nil {
			t.Fatal(err)
		}
		rep.Inventory.Images = append(rep.Inventory.Images, imageTarget{Name: id, ImageID: id})
	}
	if err := g.sendImages(t.Context(), rep); err == nil || len(got) != 2 || g.state.Images[idB] == 0 || g.state.Failed[idA].Text == "" {
		t.Error(err, got, g.state)
	}
	if _, err := os.Stat(g.listFile(idA)); err == nil {
		t.Error("the refused list must go away")
	}
	if g.sendImages(t.Context(), rep); len(got) != 2 {
		t.Error("the agent sent the same images again")
	}
	if b, _ := os.ReadFile(d + "/state.json"); !strings.Contains(string(b), idA) {
		t.Error("the agent did not save the failure")
	}
}

type roundTrip func(*http.Request) int

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: f(r), Body: http.NoBody, Request: r}, nil
}

// The text of the format has a new time and new numbers each time. Only the contents are important.
func TestContentHash(t *testing.T) {
	list := func(serial, version string) imageReport {
		return imageReport{List: json.RawMessage(`{"serialNumber":"` + serial + `","components":[{"name":"a","version":"` + version + `"}]}`), Checks: []rResult{}}
	}
	a, _ := contentHash("x", list("1", "1"))
	b, _ := contentHash("x", list("2", "1"))
	c, _ := contentHash("x", list("1", "2"))
	d, _ := contentHash("y", list("1", "1"))
	if a != b || a == c || a == d || !imageID.MatchString(a) {
		t.Error(a, b, c, d)
	}
}

func TestWithoutLabels(t *testing.T) {
	b, err := withoutLabels([]byte(`{"a":1,"metadata":{"component":{"name":"x","properties":[{"name":"aquasecurity:trivy:Labels:note","value":"geheim"},{"name":"aquasecurity:trivy:ImageID","value":"id"}]}}}`))
	if s := string(b); err != nil || strings.Contains(s, "geheim") || !strings.Contains(s, `"value":"id"`) || !strings.Contains(s, `"a":1`) {
		t.Error(err, s)
	}
}

func TestOtherSchema(t *testing.T) {
	path := t.TempDir() + "/t.db"
	for range 2 { // The second time, the database is already there.
		db, err := openDB(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO packages VALUES(1234,'ssl','1','debian','','','','')"); err == nil {
			t.Error("the connection between the tables is missing")
		}
		db.Close()
	}
	db, _ := openDB(path)
	db.Exec("PRAGMA user_version=5")
	db.Close()
	if _, err := openDB(path); err == nil || !strings.Contains(err.Error(), "version 5") {
		t.Error(err)
	}
}
