package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// This file looks for settings of a server that make an attack easier. It sends only the settings that are not good, and
// never the text of a file. IOC-004 already finds a second user with the ID 0.

// Hardening has a list for each check. An empty list: all is good. A missing list: not examined.
type Hardening struct {
	SSH    []Setting `json:"ssh,omitzero"`
	Kernel []Setting `json:"kernel,omitzero"`
	Unread []string  `json:"unread,omitempty"` // Files of SSH that the check could not read
}

type Setting struct {
	Rule  string `json:"rule"`
	Name  string `json:"name"`
	Value string `json:"value"`
	File  string `json:"file,omitempty"`  // Empty: no file sets it, so it is the default.
	Match bool   `json:"match,omitempty"` // SSH uses it only for some users or addresses.
}

const (
	maxSettings  = 50
	maxSSHFile   = 1 << 20
	maxSSHFiles  = 200
	maxSSHDepth  = 16 // sshd has the same limit.
	sshPassword  = "passwordauthentication"
	sshKeyboard  = "kbdinteractiveauthentication"
	sshPAM       = "usepam"
	sshRoot      = "permitrootlogin"
	sshEmpty     = "permitemptypasswords"
	sshMethods   = "authenticationmethods"
	sshdConfig   = "/etc/ssh/sshd_config"
	kernelValues = "/proc/sys" // A container also sees these values of the server.
)

var (
	settingFormat = regexp.MustCompile(`^HST-\d{3}$`)
	settingName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,60}$`)
	settingValue  = regexp.MustCompile(`^[a-z0-9-]{1,30}$`)

	// The smallest good value of each setting
	kernelMinimum = []struct {
		name string
		min  int
	}{{"fs.protected_hardlinks", 1}, {"fs.protected_symlinks", 1}, {"kernel.kptr_restrict", 1}, {"kernel.randomize_va_space", 2}, {"kernel.unprivileged_bpf_disabled", 1}}
)

func (h *Hardening) check() error {
	if h == nil {
		return nil
	}
	if len(h.SSH) > maxSettings || len(h.Kernel) > maxSettings || len(h.Unread) > maxSSHFiles {
		return errors.New("too many settings")
	}
	for _, s := range slices.Concat(h.SSH, h.Kernel) {
		if !settingFormat.MatchString(s.Rule) || !settingName.MatchString(s.Name) || !settingValue.MatchString(s.Value) || s.File != "" && !common.GoodDir(s.File) {
			return errors.New("a setting of the server is not valid")
		}
	}
	if slices.ContainsFunc(h.Unread, func(f string) bool { return !common.GoodDir(f) }) {
		return errors.New("a file name is not valid")
	}
	return nil
}

func kernelSettings(dir string) ([]Setting, error) {
	out, known := []Setting{}, 0
	for _, k := range kernelMinimum {
		b, err := os.ReadFile(filepath.Join(dir, strings.ReplaceAll(k.name, ".", "/")))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) { // This kernel does not have the setting.
				return nil, err
			}
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%s has a value that is not known", k.name)
		}
		if known++; n < k.min {
			out = append(out, Setting{Rule: "HST-004", Name: k.name, Value: strconv.Itoa(n)})
		}
	}
	if known == 0 {
		return nil, errors.New("the kernel shows no settings")
	}
	return out, nil
}

type sshValue struct{ value, file string }

// sshValues has only the first value of each setting, because sshd ignores the next ones.
type sshValues map[string]sshValue

func (v sshValues) get(name, usual string) sshValue {
	if x, ok := v[name]; ok {
		return x
	}
	return sshValue{value: usual}
}

// sshPart is a part of the settings: for all users, or for one Match.
type sshPart struct {
	values sshValues
	some   bool // Only for some users or addresses
}

type sshConfig struct {
	root   string
	global sshPart
	all    sshPart   // From "Match all". These values replace the global ones.
	blocks []sshPart // From each other Match
	files  int
	unread []string
	blind  bool // A file for all users is not readable. It can set each value that is not known yet.
}

func (c *sshConfig) skip(file string, to sshPart) {
	if file = docker.CleanPath(file); !slices.Contains(c.unread, file) && len(c.unread) < maxSSHFiles {
		c.unread = append(c.unread, file)
	}
	c.blind = c.blind || !to.some
}

// read adds the settings of a file to the values "to". A Match ends with its file.
func (c *sshConfig) read(file string, to sshPart, depth int) {
	name := filepath.Join(c.root, file)
	st, err := os.Stat(name)
	if c.files++; err != nil || !st.Mode().IsRegular() || st.Size() > maxSSHFile || c.files > maxSSHFiles || depth > maxSSHDepth {
		c.skip(file, to)
		return
	}
	b, err := os.ReadFile(name)
	if err != nil {
		c.skip(file, to)
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		key, args := sshLine(l)
		switch key {
		case "":
		case "include":
			for _, p := range args {
				c.include(p, to, depth)
			}
		case "match":
			if len(args) == 1 && strings.EqualFold(args[0], "all") {
				to = c.all
			} else {
				to = sshPart{sshValues{}, true}
				c.blocks = append(c.blocks, to)
			}
		case sshPassword, sshKeyboard, sshPAM, sshRoot, sshEmpty, sshMethods:
			// After a file that is not readable, nobody knows if this is really the first value.
			if _, ok := to.values[key]; !ok && len(args) > 0 && (to.some || !c.blind) {
				to.values[key] = sshValue{strings.ToLower(strings.Join(args, " ")), docker.CleanPath(file)}
			}
		}
	}
}

func (c *sshConfig) include(pattern string, to sshPart, depth int) {
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join("/etc/ssh", pattern)
	}
	pattern = filepath.Clean(pattern)
	if c.root != "/" && !strings.HasPrefix(pattern, "/etc/") {
		c.skip(pattern, to) // The proxy sees only /etc.
		return
	}
	dirs, _ := filepath.Glob(filepath.Join(c.root, filepath.Dir(pattern)))
	for _, d := range dirs {
		if _, err := os.ReadDir(d); err != nil {
			c.skip(inRoot(c.root, d), to)
		}
	}
	files, err := filepath.Glob(filepath.Join(c.root, pattern))
	if err != nil {
		c.skip(pattern, to)
	}
	for _, f := range files {
		c.read(inRoot(c.root, f), to, depth+1)
	}
}

// sshLine splits a line such as `PasswordAuthentication no # text`. sshd also accepts "=" after the name, and quotes.
func sshLine(l string) (key string, args []string) {
	l = strings.TrimSpace(l)
	n := strings.IndexAny(l, " \t=\"")
	if n <= 0 || l[0] == '#' {
		return "", nil
	}
	key, l = strings.ToLower(l[:n]), strings.TrimPrefix(strings.TrimLeft(l[n:], " \t"), "=")
	for _, a := range strings.Fields(l) {
		if a[0] == '#' {
			break
		}
		if a = strings.Trim(a, `"`); a != "" {
			args = append(args, a)
		}
	}
	switch key {
	case "challengeresponseauthentication", "skeyauthentication":
		key = sshKeyboard // The earlier names
	}
	return key, args
}

// sshProblems uses the defaults of OpenSSH for the settings that no file has.
func sshProblems(v sshValues) (out []Setting) {
	add := func(rule, name string, x sshValue) {
		out = append(out, Setting{Rule: rule, Name: name, Value: x.value, File: x.file})
	}
	password, keyboard, root, empty := v.get(sshPassword, "yes"), v.get(sshKeyboard, "yes"), v.get(sshRoot, "prohibit-password"), v.get(sshEmpty, "no")
	byPassword := password.value == "yes"
	// PAM usually asks for the password, so this is a second way to use it.
	byKeyboard := keyboard.value == "yes" && v.get(sshPAM, "no").value == "yes"
	if !passwordIsEnough(v.get(sshMethods, "any").value) || !byPassword && !byKeyboard {
		return nil
	}
	if byPassword {
		add("HST-001", "PasswordAuthentication", password)
	} else {
		add("HST-001", "KbdInteractiveAuthentication", keyboard)
	}
	if root.value == "yes" {
		add("HST-002", "PermitRootLogin", root)
	}
	if empty.value == "yes" && byPassword {
		add("HST-003", "PermitEmptyPasswords", empty)
	}
	return out
}

// passwordIsEnough is false if each permitted combination also needs a key.
func passwordIsEnough(methods string) bool {
	return slices.ContainsFunc(strings.Fields(methods), func(l string) bool {
		return !slices.ContainsFunc(strings.Split(l, ","), func(m string) bool {
			m, _, _ = strings.Cut(m, ":")
			return m != "any" && m != "password" && m != "keyboard-interactive"
		})
	})
}

// sshSettings examines the settings below root. It returns no list if an unreadable file can change the result.
func sshSettings(root string) (h Hardening) {
	if _, err := os.Lstat(filepath.Join(root, sshdConfig)); errors.Is(err, fs.ErrNotExist) {
		h.SSH = []Setting{} // There is no SSH server.
		return h
	}
	c := sshConfig{root: root, global: sshPart{values: sshValues{}}, all: sshPart{values: sshValues{}}}
	c.read(sshdConfig, c.global, 0)
	h.Unread = c.unread
	with := func(v sshValues) sshValues {
		out := sshValues{}
		for _, m := range []sshValues{c.global.values, c.all.values, v} {
			for k, x := range m {
				out[k] = x
			}
		}
		return out
	}
	usual := with(nil)
	if c.blind && !(usual[sshPassword].value == "no" && (usual[sshKeyboard].value == "no" || usual[sshPAM].value == "no")) {
		return h
	}
	h.SSH = append([]Setting{}, sshProblems(usual)...)
	for _, b := range c.blocks {
		for _, s := range sshProblems(with(b.values)) {
			if !slices.ContainsFunc(h.SSH, func(x Setting) bool { return x.Rule == s.Rule }) {
				s.Match = true
				h.SSH = append(h.SSH, s)
			}
		}
	}
	return h
}

// hardening has no memory: Bilgewatch keeps the findings of a check that has no result.
func (g *Agent) hardening(ctx context.Context) *Hardening {
	h := Hardening{}
	var sshErr, kernelErr error
	// Settings can stay after somebody removed the SSH server. /usr can be missing in the Compose file.
	_, noUsr := os.Stat(filepath.Join(g.Root, "usr/sbin"))
	_, noServer := os.Stat(filepath.Join(g.Root, "usr/sbin/sshd"))
	if _, err := os.Stat(filepath.Join(g.Root, "etc/passwd")); noUsr == nil && errors.Is(noServer, fs.ErrNotExist) {
		h.SSH = []Setting{}
	} else if err == nil {
		h = sshSettings(g.Root)
	} else if sshErr = docker.New(g.Run.DockerHost).Get(ctx, "/ssh", nil, &h); sshErr != nil {
		h = Hardening{}
	}
	h.Kernel, kernelErr = kernelSettings(kernelValues)
	text := ""
	if err := errors.Join(sshErr, kernelErr); err != nil {
		text = err.Error()
	}
	if text != g.hardeningErr && text != "" { // The local agent looks each minute.
		log.Printf("settings of the server: %s", text)
	}
	g.hardeningErr = text
	return &h
}

// serveSSH is for the local agent, for the same reason as serveSigns.
func serveSSH(w http.ResponseWriter, root string) {
	if _, err := os.Stat(filepath.Join(root, "etc/passwd")); root == "" || err != nil {
		http.Error(w, `{"message":"the proxy does not have the folder /etc of the host"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sshSettings(root))
}
