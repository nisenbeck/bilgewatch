package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// This file looks for four things that a correct server almost never has, but that attackers often use to come back.
// It does not compare with an earlier state, so nobody must confirm a usual change.

const (
	maxSigns = 200
	unread   = "unread" // Not a sign, but a place that the check could not read.
)

// sign has only names and paths. A command can contain a password, so it stays on the server.
type sign struct {
	Rule  string `json:"rule"`
	Name  string `json:"name"` // The file, the program or the user
	Where string `json:"where,omitempty"`
}

var (
	errDpkgWorks = errors.New("dpkg changes files at this moment")

	tempProgram = regexp.MustCompile(`(?:^|[;&|(]\s*|\b(?:sh|bash|dash|python3?|perl|nohup|setsid|exec)\s+(?:-\w+\s+)*["']?)((?:/var/tmp|/tmp|/dev/shm)/[^\s"';&|)]+)`)
	unitCommand = regexp.MustCompile(`^\s*Exec\w+\s*=[-@:+!|\s]*["']?(.*)`)
	cronTime    = regexp.MustCompile(`^\s*(@\w+|(\S+\s+){5})\s*\S+\s+`)

	unitDirs = []string{"etc/systemd/system", "usr/lib/systemd/system", "usr/local/lib/systemd/system"}
	cronJobs = []string{"etc/crontab", "etc/cron.d/*", "etc/cron.*ly/*", "etc/rc.local"}
)

// findSigns does the checks for the folders that are below root. The local agent sees /usr, and the Docker proxy sees /etc.
func findSigns(ctx context.Context, root string) ([]sign, error) {
	before := dpkgTime(root)
	if dpkgBusy(before) {
		return nil, errDpkgWorks
	}
	out := []sign{}
	add := func(rule, name, where string) {
		s := sign{rule, cleanPath(name), cleanPath(where)}
		if len(out) < maxSigns && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}

	read := func(name string) string {
		b, err := os.ReadFile(name)
		if errors.Is(err, os.ErrPermission) {
			add(unread, inRoot(root, name), "")
		}
		return string(b)
	}

	b := read(filepath.Join(root, "etc/ld.so.preload"))
	for _, l := range strings.Split(string(b), "\n") {
		l, _, _ = strings.Cut(l, "#")
		for _, p := range strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' || r == '\r' }) {
			if p[0] == '-' {
				p = "./" + p // The server refuses names that look like an option.
			}
			add("IOC-003", p, "/etc/ld.so.preload")
		}
	}

	b = read(filepath.Join(root, "etc/passwd"))
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && f[0] != "root" {
			if id, err := strconv.Atoi(f[2]); err == nil && id == 0 {
				add("IOC-004", "user "+f[0], "/etc/passwd")
			}
		}
	}

	files, err := rootPrograms(ctx, root)
	if err != nil {
		return nil, err
	}
	for _, p := range files {
		add("IOC-005", p, "")
	}

	for _, d := range unitDirs {
		filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrPermission) {
				add(unread, inRoot(root, p), "")
			} else if err == nil && !e.IsDir() {
				for _, l := range commandLines(p, read) {
					if m := unitCommand.FindStringSubmatch(l); m != nil {
						if x := tempProgram.FindStringSubmatch(m[1]); x != nil {
							add("IOC-006", x[1], inRoot(root, p))
						}
					}
				}
			}
			return nil
		})
	}
	for _, g := range cronJobs {
		dirs, _ := filepath.Glob(filepath.Join(root, filepath.Dir(g)))
		for _, d := range dirs {
			if _, err := os.ReadDir(d); errors.Is(err, os.ErrPermission) {
				add(unread, inRoot(root, d), "")
			}
		}
		list, _ := filepath.Glob(filepath.Join(root, g))
		for _, p := range list {
			table := g == "etc/crontab" || g == "etc/cron.d/*"
			for _, l := range commandLines(p, read) {
				if table {
					l = cronTime.ReplaceAllString(l, "")
				}
				if x := tempProgram.FindStringSubmatch(strings.TrimSpace(l)); x != nil {
					add("IOC-006", x[1], inRoot(root, p))
				}
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !dpkgTime(root).Equal(before) {
		return nil, errDpkgWorks
	}
	return out, nil
}

func inRoot(root, p string) string {
	rel, _ := filepath.Rel(root, p)
	return "/" + rel
}

// commandLines returns the lines without comments. A line that ends with \ continues on the next line.
func commandLines(name string, read func(string) string) (out []string) {
	st, err := os.Stat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil
	}
	for _, l := range strings.Split(strings.ReplaceAll(read(name), "\\\n", " "), "\n") {
		if t := strings.TrimSpace(l); t != "" && t[0] != '#' {
			out = append(out, l)
		}
	}
	return out
}

// rootPrograms finds programs that run as root for each user, and that are not from a package.
func rootPrograms(ctx context.Context, root string) (out []string, err error) {
	for _, d := range []string{"usr", "opt"} {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return ctx.Err() // The agent cannot read some folders.
			}
			st, err := e.Info()
			if err != nil || st.Mode()&os.ModeSetuid == 0 || st.Mode()&0o111 == 0 {
				return ctx.Err()
			}
			if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Uid == 0 {
				out = append(out, inRoot(root, p))
			}
			return ctx.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	known := map[string]bool{}
	lists, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/info/*.list"))
	if len(lists) == 0 {
		return nil, nil // Without the lists, each program would be a finding.
	}
	for _, l := range append(lists, filepath.Join(root, "var/lib/dpkg/diversions")) {
		f, err := os.Open(l)
		if err != nil {
			return nil, err
		}
		s := bufio.NewScanner(f)
		for s.Scan() {
			known[strings.TrimPrefix(s.Text(), "/usr")] = true
		}
		f.Close()
		if s.Err() != nil {
			return nil, s.Err()
		}
	}
	return slices.DeleteFunc(out, func(p string) bool { return known[strings.TrimPrefix(p, "/usr")] }), nil
}

// serveSigns is for the local agent. The agent must not see /etc, because it has password hashes and private keys.
func serveSigns(w http.ResponseWriter, r *http.Request, root string) {
	if _, err := os.Stat(filepath.Join(root, "etc/passwd")); root == "" || err != nil {
		http.Error(w, `{"message":"the proxy does not have the folder /etc of the host"}`, http.StatusNotFound)
		return
	}
	out, err := findSigns(r.Context(), root)
	if err != nil {
		log.Printf("signs of an attack: %v", err)
		http.Error(w, `{"message":"the check failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// hostSigns looks each hour. If a part of the check fails, the last result stays, because a finding must not go away then.
func (g *agent) hostSigns(ctx context.Context) []sign {
	last := func() []sign {
		if time.Since(time.Unix(g.state.SignsAt, 0)) > maxAge {
			return nil // The server then shows that the check does not work.
		}
		return g.state.Signs
	}
	if !g.again && time.Since(time.Unix(g.state.SignsTry, 0)) < containerCheck {
		return last()
	}
	out, err := findSigns(ctx, g.root)
	if _, missing := os.Stat(filepath.Join(g.root, "etc/passwd")); err == nil && missing != nil {
		var more []sign
		if err = NewDocker(g.app.cfg.DockerHost).slow().get(ctx, "/signs", nil, &more); errors.Is(err, errNotFound) {
			more, err = []sign{{unread, "/etc", ""}}, nil // An old Compose file. The result for /usr is still good.
		}
		out = append(more, out...)
		out = out[:min(len(out), maxSigns)]
	}
	if errors.Is(err, errDpkgWorks) {
		return last() // This takes only some minutes.
	}
	if g.state.SignsTry = now(); err == nil {
		g.state.Signs, g.state.SignsAt = out, now()
	} else {
		log.Printf("signs of an attack: %v", err)
	}
	return last()
}

func checkSigns(l []sign) error {
	if len(l) > maxSigns {
		return errors.New("too many signs of an attack")
	}
	for _, s := range l {
		if s.Rule != unread && hostRules[s.Rule] == "" || !goodDir(s.Name) || s.Where != "" && !goodDir(s.Where) {
			return errors.New("a sign of an attack is not valid")
		}
	}
	return nil
}
