package agent

import (
	"bufio"
	"context"
	"encoding/binary"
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

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// This file looks for things that a correct server almost never has, but that attackers often use to come back.
// It does not compare with an earlier state, so nobody must confirm a usual change.

const (
	MaxSigns = 200
	Unread   = "unread" // Not a sign, but a place that the check could not read.
)

// sign has only names and paths. A command can contain a password, so it stays on the server.
type Sign struct {
	Rule  string `json:"rule"`
	Name  string `json:"name"` // The file, the program or the user
	Where string `json:"where,omitempty"`
}

var (
	errDpkgWorks = errors.New("dpkg changes files at this moment")

	// strangeProgram finds the start of a program in a temporary, hidden or personal folder.
	strangeProgram = regexp.MustCompile(`(?:^|[;&|(]\s*|\b(?:sh|bash|dash|python3?|perl|nohup|setsid|exec)\s+(?:-\w+\s+)*["']?)((?:(?:/var/tmp|/tmp|/dev/shm|/home|/root)/|(?:/[^\s"';&|)/]+)*/\.[^\s"';&|)/.])[^\s"';&|)]*)`)
	personal       = regexp.MustCompile(`^/(home|root)/`)
	// These programs can start each other program or change each file. No package gives them the rights of root.
	neverRoot   = regexp.MustCompile(`/(ba|da|z|k|c|tc|fi)?sh$|/(python|perl|ruby|php|lua|node|tclsh)[\d.]*$|/(busybox|env|find|xargs|[gmn]?awk|sed|vim?(\.\w+)?|nano|ed|less|more|cat|cp|mv|dd|tar|tee|chmod|chown|setcap|gdb|strace|openssl|curl|wget|socat|nc(\.\w+)?|nmap|rsync|docker)$`)
	unitCommand = regexp.MustCompile(`^\s*Exec\w+\s*=[-@:+!|\s]*["']?(.*)`)
	cronTime    = regexp.MustCompile(`^\s*(@\w+|(\S+\s+){5})\s*\S+\s+`)

	unitDirs = []string{"etc/systemd/system", "usr/lib/systemd/system", "usr/local/lib/systemd/system"}
	cronJobs = []string{"etc/crontab", "etc/cron.d/*", "etc/cron.*ly/*", "etc/rc.local"}
)

// Severe is false for a program in the folder of a user: often it is a script of the administrator.
func (s Sign) Severe() bool { return s.Rule != "IOC-006" || !personal.MatchString(s.Name) }

// FindSigns does the checks for the folders that are below root. The local agent sees /usr, and the Docker proxy sees /etc.
func FindSigns(ctx context.Context, root string) ([]Sign, error) {
	before := dpkgTime(root)
	if dpkgBusy(before) {
		return nil, errDpkgWorks
	}
	out := []Sign{}
	add := func(rule, name, where string) {
		s := Sign{rule, docker.CleanPath(name), docker.CleanPath(where)}
		if len(out) < MaxSigns && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}

	read := func(name string) string {
		b, err := os.ReadFile(name)
		if errors.Is(err, os.ErrPermission) {
			add(Unread, inRoot(root, name), "")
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
		if neverRoot.MatchString(p) {
			add("IOC-007", p, "")
		} else {
			add("IOC-005", p, "")
		}
	}
	// The local agent sees /snap only if the Compose file has it.
	if _, err := os.Stat(filepath.Join(root, "usr/bin/snap")); err == nil {
		if _, err := os.Stat(filepath.Join(root, "snap")); err != nil {
			add(Unread, "/snap", "")
		}
	}

	for _, d := range unitDirs {
		filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrPermission) {
				add(Unread, inRoot(root, p), "")
			} else if err == nil && !e.IsDir() {
				for _, l := range commandLines(p, read) {
					if m := unitCommand.FindStringSubmatch(l); m != nil {
						for _, x := range strangeProgram.FindAllStringSubmatch(m[1], -1) {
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
				add(Unread, inRoot(root, d), "")
			}
		}
		list, _ := filepath.Glob(filepath.Join(root, g))
		for _, p := range list {
			table := g == "etc/crontab" || g == "etc/cron.d/*"
			for _, l := range commandLines(p, read) {
				if table {
					l = cronTime.ReplaceAllString(l, "")
				}
				for _, x := range strangeProgram.FindAllStringSubmatch(strings.TrimSpace(l), -1) {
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

// strongCaps are the capabilities that are sufficient to get all rights of root: change the owner, ignore the rights of
// files, change the user or the group, load a kernel module, read the memory of the computer or of other programs,
// administrate the system, and give capabilities to files.
const strongCaps = 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<6 | 1<<7 | 1<<16 | 1<<17 | 1<<19 | 1<<21 | 1<<31

func hasStrongCaps(path string) bool {
	b := make([]byte, 64)
	// The first number is the version, the second one has the permitted capabilities. No strong one is above 31.
	n, err := syscall.Getxattr(path, "security.capability", b)
	return err == nil && n >= 8 && binary.LittleEndian.Uint32(b[4:])&strongCaps != 0
}

// rootPrograms finds programs that give each user the rights of root, and that are not from a package or never need
// these rights.
func rootPrograms(ctx context.Context, root string) (out []string, err error) {
	for _, d := range []string{"usr", "opt"} {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return ctx.Err() // The agent cannot read some folders.
			}
			st, err := e.Info()
			if err != nil || st.Mode()&0o111 == 0 {
				return ctx.Err()
			}
			if s, ok := st.Sys().(*syscall.Stat_t); ok && st.Mode()&os.ModeSetuid != 0 && s.Uid == 0 || hasStrongCaps(p) {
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
	return slices.DeleteFunc(out, func(p string) bool { return known[strings.TrimPrefix(p, "/usr")] && !neverRoot.MatchString(p) }), nil
}

// serveSigns is for the local agent. The agent must not see /etc, because it has password hashes and private keys.
func serveSigns(w http.ResponseWriter, r *http.Request, root string) {
	if _, err := os.Stat(filepath.Join(root, "etc/passwd")); root == "" || err != nil {
		http.Error(w, `{"message":"the proxy does not have the folder /etc of the host"}`, http.StatusNotFound)
		return
	}
	out, err := FindSigns(r.Context(), root)
	if err != nil {
		log.Printf("signs of an attack: %v", err)
		http.Error(w, `{"message":"the check failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// hostSigns looks each hour. If a part of the check fails, the last result stays, because a finding must not go away then.
func (g *Agent) hostSigns(ctx context.Context) []Sign {
	last := func() []Sign {
		if older(g.State.SignsAt, maxAge) {
			return nil // The server then shows that the check does not work.
		}
		return g.State.Signs
	}
	if !g.Again && !older(g.State.SignsTry, containerCheck) {
		return last()
	}
	out, err := FindSigns(ctx, g.Root)
	if _, missing := os.Stat(filepath.Join(g.Root, "etc/passwd")); err == nil && missing != nil {
		var more []Sign
		if err = docker.New(g.Run.DockerHost).Slow().Get(ctx, "/signs", nil, &more); errors.Is(err, docker.ErrNotFound) {
			more, err = []Sign{{Unread, "/etc", ""}}, nil // An old Compose file. The result for /usr is still good.
		}
		out = append(more, out...)
		out = out[:min(len(out), MaxSigns)]
	}
	if errors.Is(err, errDpkgWorks) {
		return last() // This takes only some minutes.
	}
	if g.State.SignsTry = common.Now(); err == nil {
		g.State.Signs, g.State.SignsAt = out, common.Now()
	} else {
		log.Printf("signs of an attack: %v", err)
	}
	return last()
}

// The agent can be newer than the server, so the rule of a sign can be unknown. IOC-001 and IOC-002 are no signs.
var hostRule = regexp.MustCompile(`^IOC-(00[3-9]|0[1-9]\d|[1-9]\d\d)$`)

func CheckSigns(l []Sign) error {
	if len(l) > MaxSigns {
		return errors.New("too many signs of an attack")
	}
	for _, s := range l {
		if s.Rule != Unread && !hostRule.MatchString(s.Rule) || !common.GoodDir(s.Name) || s.Where != "" && !common.GoodDir(s.Where) {
			return errors.New("a sign of an attack is not valid")
		}
	}
	return nil
}

// HostRules has the message for each sign that this version knows.
var HostRules = map[string]string{
	"IOC-003": "Almost each program on this server loads this library first.",
	"IOC-004": "This user has the ID 0 and thus all rights of root.",
	"IOC-005": "Each user can start this program with the rights of root, and no package contains it.",
	"IOC-006": "This file starts a program from a temporary, hidden or personal folder.",
	"IOC-007": "Each user can use this program to get the rights of root.",
}
