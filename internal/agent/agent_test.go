package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/scan"
)

var idA, idB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

func testImage(id string) ImageReport {
	r := ImageReport{ImageID: id, List: json.RawMessage(`{"bomFormat":"CycloneDX"}`)}
	r.Meta.DiffIDs = []string{idA}
	return r
}

// fakeDocker answers like the Docker of a small server.
func fakeDocker(t *testing.T, sock string) *http.Server {
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/images/json"):
			fmt.Fprintf(w, `[{"Id":%q,"RepoTags":["app:1"],"Size":1000}]`, idA)
		case strings.HasSuffix(p, "/containers/json"):
			fmt.Fprintf(w, `[{"Id":"c1","Names":["/web"],"Image":"app:1","ImageID":%q,"State":"running"}]`, idA)
		case strings.HasSuffix(p, "/containers/c1/json"):
			io.WriteString(w, `{"Id":"c1","Name":"/web","Config":{"Image":"app:1"},"HostConfig":{"Privileged":true}}`)
		case strings.HasSuffix(p, "/containers/c1/changes"): // The answer of the proxy
			io.WriteString(w, `{"list":[{"path":"/tmp/miner","size":9}]}`)
		case strings.HasSuffix(p, "/volumes"):
			io.WriteString(w, `{"Volumes":[{"Name":"shop_db","CreatedAt":"2026-01-02T03:04:05Z","Mountpoint":"/secret"},{"Name":"aaaa","Labels":{"com.docker.volume.anonymous":""}},{"Name":"bbbb","Labels":{"com.docker.volume.anonymous":""}},{"Name":"new"}]}`)
		case strings.HasSuffix(p, "/system/df"):
			io.WriteString(w, `{"Volumes":[{"Name":"shop_db","UsageData":{"Size":500}},{"Name":"aaaa","UsageData":{"Size":100}},{"Name":"bbbb","UsageData":{"Size":20}},{"Name":"other","UsageData":{"Size":9}}]}`)
		case strings.HasSuffix(p, "/json"):
			fmt.Fprintf(w, `{"Id":%q}`, idA)
		default:
			io.WriteString(w, "OK")
		}
	})}
	go s.Serve(l)
	return s
}

func TestAgentUnits(t *testing.T) {
	for n, u := range agentUnits("https://agents.example.org") {
		if strings.Contains(u, "Docker.sock") || n == ".service" && (!strings.Contains(u, "User=bilgewatch-agent") || strings.Contains(u, "/var/run/docker.sock")) {
			t.Error(n, u)
		}
	}
	for _, args := range [][]string{nil, {"install"}, {"send", "x"}, {"--help"}} {
		if Main(t.Context(), args) == nil {
			t.Error(args)
		}
	}
}

// Docker makes empty folders for the paths of the Compose file that a system without dpkg does not have.
func TestCollectWithoutPackages(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"etc/debian_version", "var/lib/dpkg", "usr/local/bin", "opt/tool"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(root+"/etc/os-release", []byte("ID=rocky"), 0o644)
	os.WriteFile(root+"/opt/tool/tool", []byte("\x7fELF of an rpm package"), 0o755)
	for _, spool := range []string{"", "x"} {
		g := &Agent{Run: scan.Runner{DockerHost: "tcp://127.0.0.1:1"}, Root: root, Spool: spool, Docker: "/none", Pause: time.Millisecond}
		g.lookForPrograms()
		rep, err := g.collect(t.Context())
		if err != nil || rep.HasPackages() || string(rep.Files["etc/os-release"]) != "ID=rocky" {
			t.Error(err, rep.Files)
		}
		if rep.Programs != nil || g.places != nil || rep.System != nil || rep.Signs != nil || rep.Updates != nil {
			t.Errorf("without dpkg, these checks are wrong: %+v %v", rep, g.places)
		}
	}
}
