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
	spoolName  = regexp.MustCompile(`^(enroll|refused|report)-([0-9a-f]+)\.json$`)
	prettyName = regexp.MustCompile(`(?m)^PRETTY_NAME="?([^"\n]{1,100})`)
)

func (a *App) hostFile(id int64) string {
	return filepath.Join(a.cfg.DataDir, "hosts", strconv.FormatInt(id, 10)+".json")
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
	es, _ := os.ReadDir(a.cfg.AgentIn) // Sorted: a registration comes before a report.
	for _, e := range es {
		m := spoolName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		path := filepath.Join(a.cfg.AgentIn, e.Name())
		rep, err := readReport(path)
		if err == nil {
			err = a.takeReport(m[1], m[2], rep)
		}
		if err != nil {
			log.Printf("agent file %s: %v", e.Name(), err)
		}
		if err := os.RemoveAll(path); err != nil {
			log.Printf("agent file: %v", err)
		}
	}
}

// readReport must also be safe if an attacker controls the ingest: no links, no pipes, no large files.
func readReport(path string) (rep agentReport, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return rep, err
	}
	const limit = 48 << 20
	if !st.Mode().IsRegular() || st.Size() > limit {
		return rep, errors.New("this is not a normal file, or it is too large")
	}
	err = json.NewDecoder(io.LimitReader(f, limit)).Decode(&rep)
	rep.Hostname, rep.Kernel, rep.IP = plain(rep.Hostname), plain(rep.Kernel), rep.IP[:min(len(rep.IP), 45)]
	return rep, err
}

func (a *App) takeReport(kind, key string, rep agentReport) error {
	if kind == "enroll" {
		return a.enrollHost(key, rep)
	}
	id, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		return err
	}
	var state, content, name string
	err = a.db.QueryRow("SELECT state,content,name FROM hosts WHERE id=? AND token=?", id, rep.Token).Scan(&state, &content, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("this host is not registered anymore")
	} else if err != nil {
		return err
	}
	if kind == "refused" {
		_, err := a.db.Exec("UPDATE hosts SET refused_ip=?,refused_at=? WHERE id=?", rep.IP, now(), id)
		return err
	}
	if err := checkFiles(rep.Files); err != nil {
		return err
	}
	if err := a.keepReport(id, rep); err != nil {
		return err
	}
	if state == "active" && content != contentOf(rep) {
		return a.queueHost(id, "new package list", "")
	}
	return nil
}

func contentOf(rep agentReport) string {
	return hashOf(rep.Kernel + "\x00" + string(rep.Files["etc/os-release"]) + "\x00" + string(rep.Files["etc/debian_version"]) + "\x00" + string(rep.Files["var/lib/dpkg/status"]))
}

func (a *App) keepReport(id int64, rep agentReport) error {
	if err := os.MkdirAll(filepath.Dir(a.hostFile(id)), 0o700); err != nil {
		return err
	}
	if err := writePrivate(a.hostFile(id), rep); err != nil {
		return err
	}
	system := ""
	if m := prettyName.FindSubmatch(rep.Files["etc/os-release"]); m != nil {
		system = strings.ToValidUTF8(string(m[1]), "")
	}
	_, err := a.db.Exec("UPDATE hosts SET hostname=?,kernel=?,os=?,content=?,last_ip=?,last_report=?,refused_ip='',refused_at=0 WHERE id=?", rep.Hostname, rep.Kernel, system, contentOf(rep), rep.IP, now(), id)
	return err
}

func (a *App) queueHost(id int64, trigger, by string) error {
	var target int64
	if err := a.db.QueryRow("SELECT id FROM targets WHERE host_id=? AND kind='host' AND enabled=1", id).Scan(&target); errors.Is(err, sql.ErrNoRows) {
		return nil // The target is excluded.
	} else if err != nil {
		return err
	}
	return a.queueOne(target, trigger, by)
}

// enrollHost uses a code one time. The host stays without a scan until an admin accepts it.
func (a *App) enrollHost(code string, rep agentReport) error {
	if err := checkFiles(rep.Files); err != nil {
		return err
	}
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
	b, err := os.ReadFile(a.hostFile(id))
	if errors.Is(err, os.ErrNotExist) {
		return "", "", errors.New("there is no package list from this host yet")
	} else if err != nil {
		return "", "", err
	}
	var rep agentReport
	if err := json.Unmarshal(b, &rep); err != nil {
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
	hs, err := rows(a.db, "SELECT name,state,refused_ip,last_report,accepted_at FROM hosts ORDER BY name")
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
		}
	}
	return nil
}

// ---- API ----

func (a *App) getHosts(http.ResponseWriter, *http.Request) (any, error) {
	hs, err := rows(a.db, `SELECT h.id,h.name,h.hostname,h.state,h.ip,h.last_ip,h.pin_ip,h.refused_ip,h.refused_at,h.os,h.kernel,h.code_by,h.enrolled_at,h.accepted_by,h.accepted_at,h.last_report,
		h.last_report<unixepoch()-?*3600 silent,t.id target_id,t.pkg_count FROM hosts h LEFT JOIN targets t ON t.host_id=h.id AND t.kind='host' ORDER BY h.state DESC,h.name`, silentHours)
	return map[string]any{"on": a.cfg.AgentURL != "", "items": hs}, err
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
	const file = "bilgewatch-agent.sh"
	return map[string]any{"until": until, "minutes": codeMinutes, "command": fmt.Sprintf("curl -fsSo %s %s/agent.sh && echo '%s  %s' | sha256sum -c && sudo sh %s install %s %s",
		file, a.cfg.AgentURL, hashOf(string(agentScript)), file, file, a.cfg.AgentURL, code)}, nil
}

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
		exec("INSERT INTO targets(kind,name,host_id,in_use,first_seen,last_seen) SELECT 'host',?,?,1,?,? WHERE NOT EXISTS(SELECT 1 FROM targets WHERE host_id=?)", name, id, t, t, id)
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
		return okay, a.queueHost(id, "new target", a.user(r))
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
	if rerr := os.Remove(a.hostFile(id)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		err = errors.Join(err, rerr)
	}
	return okay, errors.Join(err, a.snapshot())
}
