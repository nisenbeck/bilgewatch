package agent

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func settingNames(l []Setting) string {
	out := []string{}
	for _, s := range l {
		x := s.Rule + ":" + s.Name + ":" + filepath.Base(s.File)
		if s.Match {
			x += ":match"
		}
		out = append(out, x)
	}
	return strings.Join(out, " ")
}

// The results are the same as the ones of "sshd -T" from OpenSSH 10.
func TestSSHSettings(t *testing.T) {
	const debian = "Include /etc/ssh/sshd_config.d/*.conf\n#PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\n"
	for name, c := range map[string]struct {
		main, a, b, want string
	}{
		"the default of Debian":        {debian, "", "", "HST-001:PasswordAuthentication:."},
		"only keys":                    {debian, "PasswordAuthentication no", "", ""},
		"the first value wins":         {debian, "PasswordAuthentication no", "PasswordAuthentication yes", ""},
		"a bad value comes first":      {debian, "PasswordAuthentication yes", "PasswordAuthentication no", "HST-001:PasswordAuthentication:10-a.conf"},
		"other ways to write it":       {debian, "passwordauthentication=NO # text", "", ""},
		"quotes":                       {debian, `PasswordAuthentication "no"`, "", ""},
		"a password through PAM":       {debian, "PasswordAuthentication no\nChallengeResponseAuthentication yes", "", "HST-001:KbdInteractiveAuthentication:10-a.conf"},
		"root with a key":              {debian, "PasswordAuthentication no\nPermitRootLogin yes", "", ""},
		"root with a password":         {debian, "PermitRootLogin yes", "", "HST-001:PasswordAuthentication:. HST-002:PermitRootLogin:10-a.conf"},
		"root without a password":      {debian, "PermitRootLogin prohibit-password", "", "HST-001:PasswordAuthentication:."},
		"empty passwords":              {debian, "PermitEmptyPasswords yes", "", "HST-001:PasswordAuthentication:. HST-003:PermitEmptyPasswords:10-a.conf"},
		"a key and a password":         {debian, "AuthenticationMethods publickey,password", "", ""},
		"a key or a password":          {debian, "AuthenticationMethods publickey password", "", "HST-001:PasswordAuthentication:."},
		"only for some users":          {debian, "PasswordAuthentication no\nMatch User bob\nPasswordAuthentication yes", "", "HST-001:PasswordAuthentication:10-a.conf:match"},
		"a match ends with its file":   {debian, "Match User bob\nX11Forwarding no", "PasswordAuthentication no", ""},
		"match all replaces the value": {debian + "Match all\nPasswordAuthentication no", "PasswordAuthentication yes", "", ""},
	} {
		root := t.TempDir()
		writeFiles(t, root, map[string]string{sshdConfig: c.main, "etc/ssh/sshd_config.d/10-a.conf": c.a, "etc/ssh/sshd_config.d/50-b.conf": c.b})
		h := sshSettings(root)
		if got := settingNames(h.SSH); got != c.want || h.SSH == nil || len(h.Unread) > 0 {
			t.Errorf("%s: %q, want %q, not read: %v", name, got, c.want, h.Unread)
		}
		if err := h.check(); err != nil {
			t.Error(name, err)
		}
	}
}

// The files of cloud providers often belong to root and are not readable. They must not look like good settings.
func TestSSHFileNotReadable(t *testing.T) {
	root := t.TempDir()
	if h := sshSettings(root); h.SSH == nil || len(h.SSH) > 0 {
		t.Error("a server without SSH has no problem", h)
	}
	const cloud = "/etc/ssh/sshd_config.d/50-cloud-init.conf"
	writeFiles(t, root, map[string]string{sshdConfig: "Include sshd_config.d/*.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"})
	if err := os.MkdirAll(filepath.Join(root, cloud), 0o755); err != nil { // Root can read each file, but not a folder.
		t.Fatal(err)
	}
	if h := sshSettings(root); h.SSH != nil || len(h.Unread) != 1 || h.Unread[0] != cloud {
		t.Errorf("the file can permit passwords: %+v", h)
	}
	// If an earlier file has both values, the other file cannot change them.
	writeFiles(t, root, map[string]string{"etc/ssh/sshd_config.d/00-hardening.conf": "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"})
	if h := sshSettings(root); h.SSH == nil || len(h.SSH) > 0 || len(h.Unread) != 1 {
		t.Errorf("%+v", h)
	}
	// A strange name must not make the complete report invalid.
	writeFiles(t, root, map[string]string{sshdConfig: "Include /etc/ssh/x*\n", "etc/ssh/x\x1b": "PasswordAuthentication yes\n"})
	if h := sshSettings(root); len(h.SSH) != 1 || h.check() != nil {
		t.Errorf("%+v", h)
	}
	// The proxy sees only /etc.
	writeFiles(t, root, map[string]string{sshdConfig: "Include /opt/ssh.conf\n"})
	if h := sshSettings(root); h.SSH != nil || len(h.Unread) != 1 {
		t.Errorf("%+v", h)
	}
	// A file that contains itself must not stop the agent.
	writeFiles(t, root, map[string]string{sshdConfig: "Include /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config\n"})
	if h := sshSettings(root); h.SSH != nil {
		t.Errorf("%+v", h)
	}
}

// The command "show" must not write only a zero if the check did not work.
func TestShowHardening(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"etc/os-release": "ID=debian\n", "etc/debian_version": "13\n", DpkgStatus: "Package: a\n\n", "etc/passwd": "root:x:0:0::/root:/bin/bash\n", sshdConfig: "Include /opt/x.conf\n"})
	var out strings.Builder
	if err := (&Agent{Root: root, Docker: "/nonexistent"}).show(t.Context(), &out); err != nil || !strings.Contains(out.String(), "SSH are not examined. The agent must not read: /opt/x.conf") {
		t.Error(out.String(), err)
	}
}

func TestKernelSettings(t *testing.T) {
	dir := t.TempDir()
	if l, err := kernelSettings(dir); l != nil || err == nil {
		t.Error("no values must not look like good values", l, err)
	}
	writeFiles(t, dir, map[string]string{"kernel/kptr_restrict": "0\n", "kernel/randomize_va_space": "1\n", "fs/protected_symlinks": "1\n", "kernel/unprivileged_bpf_disabled": "2\n"})
	l, err := kernelSettings(dir)
	if got := settingNames(l); err != nil || got != "HST-004:kernel.kptr_restrict:. HST-004:kernel.randomize_va_space:." {
		t.Error(got, err)
	}
	writeFiles(t, dir, map[string]string{"kernel/kptr_restrict": "x"})
	if l, err := kernelSettings(dir); l != nil || err == nil {
		t.Error(l, err)
	}
}

func TestHardeningReport(t *testing.T) {
	good := Setting{Rule: "HST-001", Name: "PasswordAuthentication", Value: "yes", File: "/etc/ssh/sshd_config"}
	if err := (&Hardening{SSH: []Setting{good}}).check(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Setting){
		"rule":  func(s *Setting) { s.Rule = "IOC-003" },
		"name":  func(s *Setting) { s.Name = "<b>" },
		"value": func(s *Setting) { s.Value = "a b" },
		"file":  func(s *Setting) { s.File = "/a\x1b" },
	} {
		s := good
		if change(&s); (&Hardening{Kernel: []Setting{s}}).check() == nil {
			t.Error("accepted a wrong", name)
		}
	}
	if (&Hardening{SSH: make([]Setting, maxSettings+1)}).check() == nil || (&Hardening{Unread: []string{""}}).check() == nil {
		t.Error("accepted a report without a limit")
	}

	// An empty list is a result, but a missing list is none. The report must keep the difference.
	b, _ := json.Marshal(Report{Hardening: &Hardening{SSH: []Setting{}}})
	var r Report
	if err := json.Unmarshal(b, &r); err != nil || r.Hardening.SSH == nil || r.Hardening.Kernel != nil {
		t.Error(string(b), err)
	}

	root := t.TempDir()
	for _, x := range []string{"", root} {
		w := httptest.NewRecorder()
		if serveSSH(w, x); w.Code != 404 {
			t.Error("the proxy has no /etc, but it answers", w.Code)
		}
	}
	writeFiles(t, root, map[string]string{"etc/passwd": "root:x:0:0::/root:/bin/bash\n", sshdConfig: "PermitRootLogin yes\nBanner secret-text\n"})
	w := httptest.NewRecorder()
	serveSSH(w, root)
	if b := w.Body.String(); w.Code != 200 || !strings.Contains(b, "HST-002") || strings.Contains(b, "secret-text") {
		t.Error(w.Code, b)
	}
}
