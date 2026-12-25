package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/docker"
	"bilgewatch/internal/scan"
)

// The tests in this file are for problems that the reviews of the agents found.

// Small uploads must not make very large objects.
func TestManyValues(t *testing.T) {
	bomb := strings.Repeat("{},", 500000) + "{}"
	var rep Report
	if json.Unmarshal([]byte(`{"inventory":{"Containers":[`+bomb+`]}}`), &rep) == nil {
		t.Error("a report with too many containers")
	}
	var im ImageReport
	if json.Unmarshal([]byte(`{"checks":[`+bomb+`]}`), &im) == nil || json.Unmarshal([]byte(`{"meta":{"DiffIDs":[`+strings.Repeat(`"",`, 60000)+`""]}}`), &im) == nil {
		t.Error("an image with too many values")
	}
	if ManyValues([]byte(`{"a":"{,[\",,","b":[1]}`), 4) || !ManyValues([]byte(`[1,2,3]`), 2) {
		t.Error("the text in quotes does not count")
	}
	if json.Unmarshal([]byte(`{"image_id":"x","checks":[]}`), &im) != nil || im.Checks == nil || im.ImageID != "x" {
		t.Error("an empty list is not a missing list:", im)
	}
}

func TestChecksOfOtherHosts(t *testing.T) {
	image := func(c scan.Result) ImageReport {
		r := testImage(idA)
		r.Checks = []scan.Result{c}
		return r
	}
	good := image(scan.Result{Target: "app", Class: "secret", Secrets: []scan.Secret{{RuleID: "private-key", Severity: "HIGH", Match: "geheim"}}, Misconfs: []scan.Misconf{{ID: "DS-0002", PrimaryURL: "https://evil.example/"}}})
	if err := good.Check(); err != nil || good.Checks[0].Secrets[0].Match != "" || good.Checks[0].Misconfs[0].PrimaryURL != "" {
		t.Error(err, good.Checks)
	}
	for name, c := range map[string]scan.Result{
		"CVE as a secret":  {Secrets: []scan.Secret{{RuleID: "CVE-2026-1"}}},
		"CVE as a setting": {Misconfs: []scan.Misconf{{ID: "CVE-2026-12345"}}},
		"packages":         {Packages: []scan.Package{{Name: "x"}}},
		"vulnerabilities":  {Vulns: []scan.Vuln{{VulnerabilityID: "CVE-2026-1"}}},
		"too many":         {Secrets: make([]scan.Secret, 5001)},
	} {
		r := image(c)
		if r.Check() == nil {
			t.Error(name)
		}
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
	if f := failed(scan.ErrDiskFull); !f.again() {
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
	g := &Agent{Run: scan.Runner{DataDir: d}, URL: "https://x", HTTP: cl, Pause: time.Millisecond}
	g.State = sentState{Images: map[string]int64{}, Failed: map[string]failure{}}
	os.MkdirAll(d+"/images", 0o700)
	os.WriteFile(d+"/tools.txt", []byte(Version()), 0o600)
	rep := Report{Docker: true, Inventory: &docker.Inventory{}}
	for _, id := range []string{idA, idB} {
		if err := g.keepList(testImage(id)); err != nil {
			t.Fatal(err)
		}
		rep.Inventory.Images = append(rep.Inventory.Images, docker.Image{Name: id, ImageID: id})
	}
	if err := g.sendImages(t.Context(), rep); err == nil || len(got) != 2 || g.State.Images[idB] == 0 || g.State.Failed[idA].Text == "" {
		t.Error(err, got, g.State)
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
	list := func(serial, version string) ImageReport {
		return ImageReport{List: json.RawMessage(`{"serialNumber":"` + serial + `","components":[{"name":"a","version":"` + version + `"}]}`), Checks: []scan.Result{}}
	}
	a, _ := contentHash("x", list("1", "1"))
	b, _ := contentHash("x", list("2", "1"))
	c, _ := contentHash("x", list("1", "2"))
	d, _ := contentHash("y", list("1", "1"))
	if a != b || a == c || a == d || !ImageID.MatchString(a) {
		t.Error(a, b, c, d)
	}
}

func TestWithoutLabels(t *testing.T) {
	b, err := withoutLabels([]byte(`{"a":1,"metadata":{"component":{"name":"x","properties":[{"name":"aquasecurity:trivy:Labels:note","value":"geheim"},{"name":"aquasecurity:trivy:ImageID","value":"id"}]}}}`))
	if s := string(b); err != nil || strings.Contains(s, "geheim") || !strings.Contains(s, `"value":"id"`) || !strings.Contains(s, `"a":1`) {
		t.Error(err, s)
	}
}
