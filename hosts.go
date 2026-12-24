package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Hosts are other servers with an agent. Each one has one target of the type "host".
// See ingest.go for the way of a package list to this program.

const (
	codeMinutes = 15
	silentHours = 48
	maxPending  = 20
)

var (
	agentURL   = regexp.MustCompile(`^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._/-]*)?$`)
	hostName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	spoolName  = regexp.MustCompile(`^(?:(enroll)-([0-9a-f]{64})|(refused|report)-([0-9]{1,18})|(image)-([0-9]{1,18})-[A-Z0-9]{26})\.json$`)
	prettyName = regexp.MustCompile(`(?m)^PRETTY_NAME="?([^"\n]{1,100})`)
)

func (a *App) hostDir(id int64) string {
	return filepath.Join(a.cfg.DataDir, "hosts", strconv.FormatInt(id, 10))
}
func (a *App) hostFile(id int64) string { return filepath.Join(a.hostDir(id), "report.json") }
func (a *App) hostImageFile(id int64, image string) string {
	return filepath.Join(a.hostDir(id), "images", filepath.Base(strings.TrimPrefix(image, "sha256:"))+".json")
}

// writeAuth tells the ingest which codes and tokens are valid.
func (a *App) writeAuth() error {
	if a.cfg.AgentURL == "" {
		return nil
	}
	a.authMu.Lock()
	defer a.authMu.Unlock()
	f := authFile{Codes: []authCode{}, Hosts: []authHost{}}
	cs, err := a.db.Query("SELECT hash,until FROM host_codes WHERE until>?", now())
	if err != nil {
		return err
	}
	defer cs.Close()
	for cs.Next() {
		var c authCode
		if err := cs.Scan(&c.Hash, &c.Until); err != nil {
			return err
		}
		f.Codes = append(f.Codes, c)
	}
	hs, err := a.db.Query("SELECT id,token,CASE WHEN pin_ip=1 THEN ip ELSE '' END FROM hosts")
	if err != nil {
		return err
	}
	defer hs.Close()
	for hs.Next() {
		var h authHost
		if err := hs.Scan(&h.ID, &h.Token, &h.IP); err != nil {
			return err
		}
		f.Hosts = append(f.Hosts, h)
	}
	if err := errors.Join(cs.Err(), hs.Err()); err != nil {
		return err
	}
	return writePrivate(filepath.Join(a.cfg.AgentAuth, "auth.json"), f)
}

func (a *App) agentLoop(ctx context.Context) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	for {
		a.readSpool()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// readSpool handles all files from the ingest. Each file goes away, also if it is not valid.
func (a *App) readSpool() {
	es, _ := os.ReadDir(a.cfg.AgentIn)
	// A registration comes before a report, and a report comes before its images.
	order := func(e os.DirEntry) int {
		return slices.IndexFunc([]string{"enroll", "report", "image"}, func(p string) bool { return strings.HasPrefix(e.Name(), p) })
	}
	slices.SortStableFunc(es, func(x, y os.DirEntry) int { return order(x) - order(y) })
	for _, e := range es {
		m := spoolName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		path := filepath.Join(a.cfg.AgentIn, e.Name())
		if err := a.takeFile(m[1]+m[3]+m[5], m[2]+m[4]+m[6], path); err != nil {
			log.Printf("agent file %s: %v", e.Name(), err)
		}
		if err := os.RemoveAll(path); err != nil {
			log.Printf("agent file: %v", err)
		}
	}
}

// readSpoolFile must also be safe if an attacker controls the ingest: no links, no pipes, no large files.
func readSpoolFile(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	const limit = maxReport + maxReport/4 // The ingest writes the text again, and this can make it longer.
	if !st.Mode().IsRegular() || st.Size() > limit {
		return errors.New("this is not a normal file, or it is too large")
	}
	return json.NewDecoder(io.LimitReader(f, limit)).Decode(v)
}

func (a *App) takeFile(kind, key, path string) error {
	if free, ok := freeSpace(a.cfg.DataDir); ok && free < minFree {
		return errDiskFull
	}
	if kind == "image" {
		var rep imageReport
		if err := errors.Join(readSpoolFile(path, &rep), rep.check()); err != nil {
			return err
		}
		return a.takeImage(key, rep)
	}
	var rep agentReport
	if err := readSpoolFile(path, &rep); err != nil {
		return err
	}
	rep.IP = clientAddress(rep.IP)
	if kind != "refused" {
		if err := rep.check(); err != nil {
			return err
		}
	}
	if kind == "enroll" {
		return a.enrollHost(key, rep)
	}
	id, state, err := a.hostByToken(key, rep.Token)
	if err != nil {
		return err
	}
	if kind == "refused" {
		_, err := a.db.Exec("UPDATE hosts SET refused_ip=?,refused_at=? WHERE id=?", rep.IP, now(), id)
		return err
	}
	if err := a.keepReport(id, rep); err != nil {
		return err
	}
	if state != "active" {
		return nil
	}
	return a.applyHost(id, rep)
}

func (a *App) hostByToken(key, token string) (id int64, state string, err error) {
	if id, err = strconv.ParseInt(key, 10, 64); err != nil {
		return 0, "", err
	}
	err = a.db.QueryRow("SELECT state FROM hosts WHERE id=? AND token=?", id, token).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		err = errors.New("this host is not registered anymore")
	}
	return id, state, err
}

var errNoReport = errors.New("there is no report from this host yet")

const maxHostSpace = 2 << 30

// takeImage keeps the contents of an image if the last report of the host has the image.
func (a *App) takeImage(key string, rep imageReport) error {
	id, _, err := a.hostByToken(key, rep.Token)
	if err != nil {
		return err
	}
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	list, err := a.hostReport(id)
	if err != nil {
		return err
	}
	if list.Inventory == nil || !slices.ContainsFunc(list.Inventory.Images, func(im imageTarget) bool { return im.ImageID == rep.ImageID }) {
		return errors.New("the last report of the host does not have this image")
	}
	size := int64(len(rep.List) + len(rep.Programs))
	es, _ := os.ReadDir(filepath.Join(a.hostDir(id), "images"))
	for _, e := range es {
		if st, err := e.Info(); err == nil {
			size += st.Size()
		}
	}
	if size > maxHostSpace {
		return errors.New("the host uses too much space")
	}
	rep.Token = ""
	if err := os.MkdirAll(filepath.Join(a.hostDir(id), "images"), 0o700); err != nil {
		return err
	}
	if err := writePrivate(a.hostImageFile(id, rep.ImageID), rep); err != nil {
		return err
	}
	if _, err := a.db.Exec("UPDATE targets SET sbom_id=image_id,last_error=CASE WHEN last_scan_at=0 THEN '' ELSE last_error END WHERE host_id=? AND kind='image' AND image_id=?", id, rep.ImageID); err != nil {
		return err
	}
	return a.queueReports()
}

// queueReports starts scans for new data. The setting is the same as for the images of this server.
func (a *App) queueReports() error {
	if a.setting("auto_scan") != "1" {
		return nil
	}
	return a.queueNew()
}

func contentOf(rep agentReport) string {
	return hashOf(rep.Kernel + "\x00" + string(rep.Files["etc/os-release"]) + "\x00" + string(rep.Files["etc/debian_version"]) + "\x00" + string(rep.Files["var/lib/dpkg/status"]))
}

func (a *App) keepReport(id int64, rep agentReport) error {
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	if err := os.MkdirAll(a.hostDir(id), 0o700); err != nil {
		return err
	}
	rep.Token, rep.Code = "", ""
	if err := writePrivate(a.hostFile(id), rep); err != nil {
		return err
	}
	system := ""
	if m := prettyName.FindSubmatch(rep.Files["etc/os-release"]); m != nil {
		system = strings.ToValidUTF8(string(m[1]), "")
	}
	if _, err := a.db.Exec("UPDATE hosts SET hostname=?,kernel=?,os=?,last_ip=?,last_report=?,version=?,docker=?,docker_error=?,refused_ip='',refused_at=0 WHERE id=?",
		rep.Hostname, rep.Kernel, system, rep.IP, now(), rep.Version, rep.Docker, rep.DockerError, id); err != nil {
		return err
	}
	if rep.Docker && rep.Inventory == nil {
		return nil // Docker does not answer now. Keep the images.
	}
	keep := map[string]bool{}
	if rep.Inventory != nil {
		for _, im := range rep.Inventory.Images {
			keep[a.hostImageFile(id, im.ImageID)] = true
		}
	}
	files, _ := filepath.Glob(filepath.Join(a.hostDir(id), "images", "*"))
	for _, f := range files {
		if !keep[f] {
			os.Remove(f)
		}
	}
	return nil
}

// applyHost makes targets from the last report of an active host.
func (a *App) applyHost(id int64, rep agentReport) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := now()
	// The packages of the host have no image ID. A hash of the report has the same function.
	r, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,in_use,first_seen,last_seen) SELECT id,'host',name,?1,1,?2,?2 FROM hosts WHERE id=?3 AND state='active'
		ON CONFLICT(host_id,kind,name) DO UPDATE SET image_id=excluded.image_id,last_seen=excluded.last_seen,present=1`, contentOf(rep), t, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return nil // An admin deleted the host at this moment.
	}
	if !rep.Docker || rep.Inventory != nil {
		if err := saveInventory(tx, id, rep.Inventory, t); err != nil {
			return err
		}
	}
	if inv := rep.Inventory; inv != nil {
		if _, err := tx.Exec("UPDATE hosts SET dangling=?,dangling_size=? WHERE id=?", inv.Dangling, inv.DanglingSize, id); err != nil {
			return err
		}
		for _, im := range inv.Images {
			q, args := "UPDATE targets SET sbom_id=image_id WHERE host_id=? AND kind='image' AND name=?", []any{id, im.Name}
			if _, err := os.Stat(a.hostImageFile(id, im.ImageID)); err != nil {
				if rep.Failed[im.ImageID] == "" {
					continue
				}
				q, args = "UPDATE targets SET last_error=? WHERE host_id=? AND kind='image' AND name=?", []any{"The agent cannot read the image: " + rep.Failed[im.ImageID], id, im.Name}
			}
			if _, err := tx.Exec(q, args...); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return errors.Join(a.queueReports(), a.snapshot())
}

func (a *App) hostReport(id int64) (rep agentReport, err error) {
	b, err := os.ReadFile(a.hostFile(id))
	if errors.Is(err, os.ErrNotExist) {
		return rep, errNoReport
	} else if err != nil {
		return rep, err
	}
	return rep, json.Unmarshal(b, &rep)
}

func (a *App) hostImage(id int64, image string) (rep imageReport, err error) {
	b, err := os.ReadFile(a.hostImageFile(id, image))
	if errors.Is(err, os.ErrNotExist) {
		return rep, errors.New("the agent did not send the contents of this image yet")
	} else if err != nil {
		return rep, err
	}
	return rep, json.Unmarshal(b, &rep)
}

func (a *App) hostContainer(id int64, name string) (containerInspect, error) {
	rep, err := a.hostReport(id)
	if err != nil {
		return containerInspect{}, err
	}
	if rep.Inventory != nil {
		for _, c := range rep.Inventory.Containers {
			if c.Name == name {
				return c.Inspect, nil
			}
		}
	}
	return containerInspect{}, errNotFound
}

// enrollHost uses a code one time. The host stays without a scan until an admin accepts it.
func (a *App) enrollHost(code string, rep agentReport) error {
	if len(rep.Token) != 64 {
		return errors.New("the token is not valid")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var by string
	// The ingest already examined the time. One minute is for the way to here.
	if err := tx.QueryRow("DELETE FROM host_codes WHERE hash=? AND until>? RETURNING created_by", code, now()-60).Scan(&by); err != nil {
		return errors.New("the code is not valid or too old")
	}
	var id int64
	if err := tx.QueryRow("INSERT INTO hosts(name,hostname,token,ip,code_by,enrolled_at) VALUES(?,?,?,?,?,?) RETURNING id", rep.Hostname, rep.Hostname, rep.Token, rep.IP, by, now()).Scan(&id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return errors.Join(a.keepReport(id, rep), a.writeAuth(), a.audit(byItself, "Host registered", fmt.Sprintf("%s from %s, with a code of %s", rep.Hostname, rep.IP, by)))
}

// hostRoot unpacks the last package list, so that Trivy can read it like the files of this server.
func (a *App) hostRoot(id int64, tmp string) (root, kernel string, err error) {
	rep, err := a.hostReport(id)
	if err != nil {
		return "", "", err
	}
	root = filepath.Join(tmp, "root")
	for name := range agentFiles { // The names are from this program, not from the report.
		if rep.Files[name] == nil {
			continue
		}
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", "", err
		}
		if err := os.WriteFile(p, rep.Files[name], 0o600); err != nil {
			return "", "", err
		}
	}
	return root, rep.Kernel, nil
}

func (a *App) hostProblems(add func(link, name, f string, args ...any)) error {
	if a.cfg.AgentURL == "" {
		return nil
	}
	hs, err := rows(a.db, "SELECT name,state,refused_ip,last_report,docker_error FROM hosts ORDER BY name")
	if err != nil {
		return err
	}
	for _, h := range hs {
		name, last := h["name"], h["last_report"].(int64)
		switch {
		case h["state"] == "pending":
			add("#/hosts", "Hosts", "The host %s waits for your decision.", name)
		case h["refused_ip"] != "":
			add("#/hosts", "Hosts", "The host %s sent a report from the new address %s. Bilgewatch refused it.", name, h["refused_ip"])
		case now()-last > silentHours*3600:
			add("#/hosts", "Hosts", "The host %s sent no report since %s.", name, time.Unix(last, 0).Format("2006-01-02 at 15:04"))
		case h["docker_error"] != "":
			add("#/hosts", "Hosts", "Docker on the host %s does not answer to the agent: %s", name, h["docker_error"])
		}
	}
	return nil
}

// ---- API ----

func (a *App) getHosts(http.ResponseWriter, *http.Request) (any, error) {
	hs, err := rows(a.db, `SELECT h.id,h.name,h.hostname,h.state,h.ip,h.last_ip,h.pin_ip,h.refused_ip,h.refused_at,h.os,h.kernel,h.code_by,h.enrolled_at,h.accepted_by,h.accepted_at,h.last_report,h.docker,h.version,h.docker_error,h.version<>? old,(SELECT COUNT(*) FROM targets i WHERE i.host_id=h.id AND i.kind='image' AND i.present=1) images,(SELECT COUNT(*) FROM targets i WHERE i.host_id=h.id AND i.kind='container' AND i.present=1) containers,
		h.last_report<unixepoch()-?*3600 silent,t.id target_id,t.pkg_count FROM hosts h LEFT JOIN targets t ON t.host_id=h.id AND t.kind='host' ORDER BY h.state DESC,h.name`, agentVersion(), silentHours)
	out := map[string]any{"on": a.cfg.AgentURL != "", "items": hs}
	if err == nil && a.cfg.AgentURL != "" {
		out["update"], err = agentCommand(a.cfg.AgentURL, "update")
	}
	return out, err
}

func (a *App) postHostCode(_ http.ResponseWriter, r *http.Request) (any, error) {
	if a.cfg.AgentURL == "" {
		return nil, bad("Agents are off. Set AGENT_URL in the .env file.")
	}
	var n int
	if err := a.db.QueryRow("SELECT (SELECT COUNT(*) FROM hosts WHERE state='pending')+(SELECT COUNT(*) FROM host_codes WHERE until>?)", now()).Scan(&n); err != nil {
		return nil, err
	}
	if n >= maxPending {
		return nil, bad("Too many hosts or codes wait. Accept or delete some hosts first.")
	}
	code, until := rand.Text(), now()+codeMinutes*60
	if _, err := a.db.Exec("INSERT INTO host_codes(hash,until,created_by) VALUES(?,?,?)", hashOf(code), until, a.user(r)); err != nil {
		return nil, err
	}
	note(r, "Valid for %d minutes", codeMinutes)
	if err := a.writeAuth(); err != nil {
		return nil, err
	}
	cmd, err := agentCommand(a.cfg.AgentURL, "install "+a.cfg.AgentURL+" "+code)
	return map[string]any{"until": until, "minutes": codeMinutes, "command": cmd}, err
}

// agentCommand loads the agent, compares its checksum and starts it. The checksum comes from this program
// and not from the ingest, so a changed ingest cannot give a different file to a server.
func agentCommand(url, args string) (string, error) {
	hash, err := selfHash()
	return fmt.Sprintf("curl -fsSo %[1]s %[2]s/agent/%[1]s && echo '%[3]s  %[1]s' | sha256sum -c && chmod +x %[1]s && sudo ./%[1]s %[4]s", "bilgewatch-agent", url, hash, args), err
}

var selfHash = sync.OnceValues(func() (string, error) { return fileHash("/proc/self/exe") })

func (a *App) patchHost(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Accept    bool    `json:"accept"`
		Name      *string `json:"name"`
		PinIP     *bool   `json:"pin_ip"`
		RefusedIP string  `json:"refused_ip"` // The refused address that is now permitted.
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var name, state, refused string
	if err := tx.QueryRow("SELECT name,state,refused_ip FROM hosts WHERE id=?", id).Scan(&name, &state, &refused); err != nil {
		return nil, err
	}
	old, changes := name, []string{}
	exec := func(q string, args ...any) {
		if err == nil {
			_, err = tx.Exec(q, args...)
		}
	}
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
	}
	if name != old || in.Accept {
		if !hostName.MatchString(name) {
			return nil, bad("Use a name with letters, digits, dots, hyphens and underscores.")
		}
		var used int
		if err := tx.QueryRow("SELECT (SELECT COUNT(*) FROM hosts WHERE name=?1 COLLATE NOCASE AND id<>?2 AND state='active')+(SELECT COUNT(*) FROM targets WHERE kind='host' AND name=?1 COLLATE NOCASE AND host_id<>?2)", name, id).Scan(&used); err != nil {
			return nil, err
		}
		if used > 0 || strings.EqualFold(name, a.cfg.HostLabel) {
			return nil, bad("A different host already has this name.")
		}
		exec("UPDATE hosts SET name=? WHERE id=?", name, id)
		exec("UPDATE targets SET name=? WHERE host_id=? AND kind='host'", name, id)
		if name != old {
			changes = append(changes, "name: "+old+" → "+name)
		}
	}
	if in.PinIP != nil {
		// The present address becomes the permitted one.
		exec("UPDATE hosts SET pin_ip=?,ip=CASE WHEN ? AND last_ip<>'' THEN last_ip ELSE ip END WHERE id=? AND pin_ip<>?", *in.PinIP, *in.PinIP, id, *in.PinIP)
		changes = append(changes, map[bool]string{true: "only the known address is permitted", false: "each address is permitted"}[*in.PinIP])
	}
	if in.RefusedIP != "" {
		if in.RefusedIP != refused {
			return nil, bad("The address changed again. Load the page again.")
		}
		exec("UPDATE hosts SET ip=refused_ip,refused_ip='',refused_at=0 WHERE id=?", id)
		changes = append(changes, "address "+refused+" permitted")
	}
	if in.Accept && state != "active" {
		t := now()
		exec("UPDATE hosts SET state='active',accepted_by=?,accepted_at=? WHERE id=?", a.user(r), t, id)
		changes = append([]string{"accepted"}, changes...)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if len(changes) > 0 {
		note(r, "%s: %s", name, strings.Join(changes, ", "))
	}
	if err := a.writeAuth(); err != nil {
		return nil, err
	}
	if slices.Contains(changes, "accepted") {
		rep, err := a.hostReport(id)
		if errors.Is(err, errNoReport) {
			return okay, nil // For example after a restore on a new server. The next report has all data.
		} else if err != nil {
			return nil, err
		}
		if err := a.applyHost(id, rep); err != nil {
			return nil, err
		}
		// Without automatic scans, the admin still sees a result for the host. The images stay for a manual scan.
		if a.setting("auto_scan") != "1" {
			var target int64
			if err := a.db.QueryRow("SELECT id FROM targets WHERE host_id=? AND kind='host'", id).Scan(&target); err != nil {
				return nil, err
			}
			return okay, a.queueOne(target, "new target", a.user(r))
		}
	}
	return okay, nil
}

func (a *App) deleteHost(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	h, err := row(a.db, "DELETE FROM hosts WHERE id=? RETURNING name,state,last_ip", id)
	if err != nil {
		return nil, err
	}
	note(r, "%s (%s, %s)", h["name"], h["last_ip"], h["state"])
	// First the token: after this, the ingest refuses the host.
	err = a.writeAuth()
	if _, derr := a.db.Exec("DELETE FROM targets WHERE host_id=?", id); derr != nil {
		err = errors.Join(err, derr)
	}
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	return okay, errors.Join(err, os.RemoveAll(a.hostDir(id)), a.snapshot())
}
