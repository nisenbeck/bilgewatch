package server

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// If Docker stops, the images stay. If Docker goes away and comes back, the agent sends all lists again.
func TestDockerComesBack(t *testing.T) {
	x := hostsApp(t)
	im := docker.Image{Name: "app:1", ImageID: idA, Containers: []docker.ContainerRef{{Name: "web", State: "running"}}}
	auth := x.dockerHost(tokenA, "web1", im)
	x.send("/v1/image", packed(testImage(idA)), 200, auth...)
	r := testReport(dpkg)
	r.Docker, r.DockerError = true, "stopped"
	report := func(r agent.Report) {
		x.ingest.Last = map[string]time.Time{}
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
	auth := x.dockerHost(tokenA, "web1", docker.Image{Name: "app:1", ImageID: idA})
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
	x.dockerHost(tokenA, "web1", docker.Image{Name: "app:1", ImageID: idA})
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
	x.dockerHost(tokenA, "web1", docker.Image{Name: "app:1", ImageID: idA})
	rep := dockerReport(docker.Image{Name: "local:1", ImageID: idB})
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
	other.Token = common.HashOf(tokenA)
	put(x.a.cfg.LocalIn, "report-1.json", other)
	put(x.a.cfg.LocalIn, "enroll-"+strings.Repeat("a", 64)+".json", rep)
	if n := x.count("SELECT COUNT(*) FROM targets WHERE name='local:1'") + x.count("SELECT COUNT(*) FROM hosts") - 1; n != 0 {
		t.Error("the local folder changed other hosts")
	}
	rep.Dirs = []docker.Image{{Name: "Büro App", ImageID: idA}}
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
	x.ingest.Last = map[string]time.Time{}
	x.send("/v1/report", goodList(dpkg), 200, auth("192.0.2.7")...)
	if x.count("SELECT COUNT(*) FROM hosts WHERE refused_ip<>''") != 1 {
		t.Error("a good report must not remove the message")
	}
	x.ingest.Last = map[string]time.Time{}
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
