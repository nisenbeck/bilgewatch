package agent

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"bilgewatch/internal/scan"
)

func TestStrangeProgram(t *testing.T) {
	for l, want := range map[string]string{
		"/tmp/x -a": "/tmp/x", "/bin/sh -c '/var/tmp/.a/b; true'": "/var/tmp/.a/b", "cd / && /dev/shm/k": "/dev/shm/k", "nohup /tmp/m &": "/tmp/m", "bash /tmp/a.sh": "/tmp/a.sh",
		"/root/backup.sh -q": "/root/backup.sh", "/bin/bash /home/a/.x/run": "/home/a/.x/run", "/usr/lib/.x/m": "/usr/lib/.x/m", "/etc/.m;true": "/etc/.m",
		"/usr/bin/a --config /root/.a.conf": "", "/usr/lib/a/../b": "", "/usr/lib/a.b/c": "", "/snap/bin/a": "", "/rootfs/a": "", "cd /root && tar c .": "",
		"/bin/rm -rf /tmp/x": "", "/usr/bin/tool --dir=/tmp/x": "", "find /tmp -delete": "", "/usr/bin/flock /tmp/lock /usr/bin/true": "", "/tmpfiles/x": "", "tool > /tmp/log": "",
	} {
		got := ""
		if m := strangeProgram.FindStringSubmatch(l); m != nil {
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
	write("etc/systemd/system/x.service.d/o.conf", "[Service]\nExecStart=\nExecStart=-/tmp/x --token secret\nExecStop=/bin/sh -c '/root/ok.sh; /tmp/evil'\n")
	want := "003 /usr/lib/libx.so /etc/ld.so.preload\n003 /lib/y.so /etc/ld.so.preload\n004 user sys2 /etc/passwd\n006 /tmp/x /etc/systemd/system/x.service.d/o.conf\n006 /root/ok.sh /etc/systemd/system/x.service.d/o.conf\n006 /tmp/evil /etc/systemd/system/x.service.d/o.conf\n006 /tmp/a /etc/crontab\n006 /dev/shm/b /etc/crontab\n006 /var/tmp/z /etc/cron.daily/z"
	if s := find(); s != want {
		t.Errorf("%s\nwant\n%s", s, want)
	}

	for name, severe := range map[string]bool{"/tmp/a": true, "/usr/lib/.x/m": true, "/root/a": false, "/home/a/.x/m": false} {
		if (Sign{Rule: "IOC-006", Name: name}).Severe() != severe {
			t.Error(name)
		}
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
	for _, s := range []Sign{{"IOC-001", "/a", ""}, {"IOC-002", "/a", ""}, {"CVE-1", "/a", ""}, {"IOC-003", "", ""}, {"IOC-003", "a\x1b", ""}, {"IOC-003", "/a", "b\n"}} {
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

// Only root can give capabilities to a file, and the user namespace of a container is sufficient for the test.
func TestRootPrograms(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("this test needs root")
	}
	root := t.TempDir()
	for _, p := range []string{"var/lib/dpkg/info", "usr/bin", "usr/local/bin", "opt"} {
		os.MkdirAll(filepath.Join(root, p), 0o755)
	}
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/diversions"), nil, 0o644)
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/info/a.list"), []byte("/usr/bin/su\n/bin/bash\n/usr/bin/python3.13\n/usr/bin/ping\n/usr/bin/perl\n/usr/bin/snap-confine\n"), 0o644)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(root, "var/lib/dpkg/info"), past, past)
	// The version of the format, the permitted and the inherited capabilities.
	caps := func(permitted uint32) []byte {
		b := make([]byte, 20)
		binary.LittleEndian.PutUint32(b, 0x02000001)
		binary.LittleEndian.PutUint32(b[4:], permitted)
		return b
	}
	for name, x := range map[string]struct {
		suid bool
		caps uint32
	}{
		"usr/bin/su": {true, 0}, "usr/bin/bash": {true, 0}, "usr/bin/python3.13": {false, 1 << 7}, "usr/bin/ping": {false, 1 << 13}, "usr/bin/perl": {}, "usr/bin/snap-confine": {false, 1 << 21},
		"usr/local/bin/caddy": {false, 1 << 10}, "usr/local/bin/tool": {false, 1 << 1}, "opt/su": {true, 0},
	} {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		if x.suid {
			os.Chmod(p, 0o755|os.ModeSetuid)
		}
		if x.caps != 0 {
			if err := syscall.Setxattr(p, "security.capability", caps(x.caps), 0); err != nil {
				t.Skip("this file system has no capabilities:", err)
			}
		}
	}
	l, err := FindSigns(t.Context(), root)
	want := []Sign{{"IOC-007", "/usr/bin/bash", ""}, {"IOC-007", "/usr/bin/python3.13", ""}, {"IOC-005", "/usr/local/bin/tool", ""}, {"IOC-005", "/opt/su", ""}}
	if err != nil || !slices.Equal(l, want) {
		t.Error(l, err)
	}
	// The Compose file does not give the snaps to the agent.
	os.WriteFile(filepath.Join(root, "usr/bin/snap"), nil, 0o755)
	if l, err = FindSigns(t.Context(), root); err != nil || !slices.Contains(l, Sign{Unread, "/snap", ""}) {
		t.Error(l, err)
	}
	os.Mkdir(filepath.Join(root, "snap"), 0o755)
	if l, err = FindSigns(t.Context(), root); err != nil || !slices.Equal(l, want) {
		t.Error(l, err)
	}
}
