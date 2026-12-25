package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/scan"
)

func TestTempProgram(t *testing.T) {
	for l, want := range map[string]string{
		"/tmp/x -a": "/tmp/x", "/bin/sh -c '/var/tmp/.a/b; true'": "/var/tmp/.a/b", "cd / && /dev/shm/k": "/dev/shm/k", "nohup /tmp/m &": "/tmp/m", "bash /tmp/a.sh": "/tmp/a.sh",
		"/bin/rm -rf /tmp/x": "", "/usr/bin/tool --dir=/tmp/x": "", "find /tmp -delete": "", "/usr/bin/flock /tmp/lock /usr/bin/true": "", "/tmpfiles/x": "", "tool > /tmp/log": "",
	} {
		got := ""
		if m := tempProgram.FindStringSubmatch(l); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: %q, want %q", l, got, want)
		}
	}
}

func TestFindSigns(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	find := func() string {
		t.Helper()
		l, err := FindSigns(t.Context(), root)
		if err != nil || l == nil {
			t.Fatal(l, err)
		}
		if err := CheckSigns(l); err != nil {
			t.Error(err)
		}
		out := []string{}
		for _, s := range l {
			out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s", s.Rule[4:], s.Name, s.Where)))
		}
		return strings.Join(out, "\n")
	}
	write("etc/passwd", "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/:/bin/false\n\nbroken\n")
	write("etc/ld.so.preload", "# nothing\n\n")
	write("etc/crontab", "SHELL=/bin/sh\n# * * * * * root /tmp/old\n17 * * * * root cd / && run-parts /etc/cron.hourly\n")
	write("usr/lib/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/a \\\n  /tmp/data\nExecStartPre=-/bin/rm -f /tmp/a.sock\n")
	if s := find(); s != "" {
		t.Error("a correct server:", s)
	}
	write("etc/passwd", "root:x:0:0::/root:/bin/bash\nsys2:x:00:0:secret:/:/bin/bash\n")
	write("etc/ld.so.preload", "/usr/lib/libx.so:/lib/y.so # text\n")
	write("etc/crontab", "* * * * * root /tmp/a --password secret\n@reboot root sh -c '/dev/shm/b'\n")
	write("etc/cron.daily/z", "#!/bin/sh\n/var/tmp/z\n")
	write("etc/systemd/system/x.service.d/o.conf", "[Service]\nExecStart=\nExecStart=-/tmp/x --token secret\n")
	want := "003 /usr/lib/libx.so /etc/ld.so.preload\n003 /lib/y.so /etc/ld.so.preload\n004 user sys2 /etc/passwd\n006 /tmp/x /etc/systemd/system/x.service.d/o.conf\n006 /tmp/a /etc/crontab\n006 /dev/shm/b /etc/crontab\n006 /var/tmp/z /etc/cron.daily/z"
	if s := find(); s != want {
		t.Errorf("%s\nwant\n%s", s, want)
	}

	// The proxy gives the agent the result only if it has the folder of the host.
	for r, code := range map[string]int{root: 200, "": 404, t.TempDir(): 404} {
		w := httptest.NewRecorder()
		serveSigns(w, httptest.NewRequest("GET", "/signs", nil), r)
		if w.Code != code || strings.Contains(w.Body.String(), "secret") {
			t.Error(r, w.Code, w.Body)
		}
	}
	write("var/lib/dpkg/status", "")
	if _, err := FindSigns(t.Context(), root); err != errDpkgWorks {
		t.Error(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	past := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(root, "var/lib/dpkg/status"), past, past)
	if _, err := FindSigns(ctx, root); err == nil {
		t.Error("a part of the result is not a result")
	}
	for _, s := range []Sign{{"IOC-001", "/a", ""}, {"IOC-003", "", ""}, {"IOC-003", "a\x1b", ""}, {"IOC-003", "/a", "b\n"}} {
		if CheckSigns([]Sign{s}) == nil {
			t.Errorf("%+v", s)
		}
	}
}

// The local agent does not see /etc. If the proxy does not answer, the last result must stay. An old proxy
// does not have /etc: then the result tells it.
func TestHostSigns(t *testing.T) {
	code := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		fmt.Fprint(w, `[{"rule":"IOC-004","name":"user x","where":"/etc/passwd"}]`)
	}))
	defer srv.Close()
	g := &Agent{Run: scan.Runner{DockerHost: "tcp://" + srv.Listener.Addr().String()}, Root: t.TempDir()}
	for _, c := range []int{404, 200, 500} {
		code, g.Again = c, true
		if n := len(g.hostSigns(t.Context())); n != 1 {
			t.Error(c, n)
		}
	}
	g = &Agent{Run: g.Run, Root: t.TempDir()}
	if g.hostSigns(t.Context()) != nil {
		t.Error("a check that failed has no result")
	}
}
