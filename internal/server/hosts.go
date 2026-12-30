package server

import (
	"bytes"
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

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
	"bilgewatch/internal/ingest"
	"bilgewatch/internal/scan"
)

// Hosts are other servers with an agent. Each one has one target of the type "host".
// See the package ingest for the way of a package list to this program.

const (
	codeMinutes = 15
	silentHours = 12
	silentOld   = 48 // An agent before revision 7 sends only after 20 hours.
	maxPending  = 20
)

var (
	hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

var (
	// "00" is not permitted: only the folder of the local agent can have files for the host 0. See takeFile.
	spoolName = regexp.MustCompile(`^(?:(enroll)-([0-9a-f]{64})|(refused|report)-(0|[1-9][0-9]{0,17})|(image)-(0|[1-9][0-9]{0,17})-[A-Z0-9]{26})\.json$`)
)

var (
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
	if _, err := os.Stat(a.cfg.AgentAuth); err != nil && a.cfg.AgentURL == "" {
		return nil
	}
	a.authMu.Lock()
	defer a.authMu.Unlock()
	f := ingest.AuthFile{Codes: []ingest.AuthCode{}, Hosts: []ingest.AuthHost{}}
	if a.cfg.AgentURL == "" { // Agents are off, so nothing is valid.
		return common.WritePrivate(filepath.Join(a.cfg.AgentAuth, "auth.json"), f)
	}
	cs, err := a.db.Query("SELECT hash,until FROM host_codes WHERE until>?", common.Now())
	if err != nil {
		return err
	}
	defer cs.Close()
	for cs.Next() {
		var c ingest.AuthCode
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
		var h ingest.AuthHost
		if err := hs.Scan(&h.ID, &h.Token, &h.IP); err != nil {
			return err
		}
		f.Hosts = append(f.Hosts, h)
	}
	if err := errors.Join(cs.Err(), hs.Err()); err != nil {
		return err
	}
	return common.WritePrivate(filepath.Join(a.cfg.AgentAuth, "auth.json"), f)
}

func (a *App) agentLoop(ctx context.Context) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	for {
		a.readSpool(a.cfg.LocalIn, true)
		if a.cfg.AgentURL != "" {
			a.readSpool(a.cfg.AgentIn, false)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// readSpool handles all files from the ingest or from the local agent. Each file goes away, also if it is
// not valid. Only the folder of the local agent can have reports for the host 0, this server.
func (a *App) readSpool(dir string, local bool) {
	if free, ok := scan.FreeSpace(a.cfg.DataDir); ok && free < scan.MinFree {
		return // The files stay until there is space again.
	}
	es, _ := os.ReadDir(dir)
	// A registration comes before a report, and a report comes before its images.
	order := func(e os.DirEntry) int {
		return slices.IndexFunc([]string{"enroll", "report", "image"}, func(p string) bool { return strings.HasPrefix(e.Name(), p) })
	}
	slices.SortStableFunc(es, func(x, y os.DirEntry) int { return order(x) - order(y) })
	for _, e := range es {
		m, path := spoolName.FindStringSubmatch(e.Name()), filepath.Join(dir, e.Name())
		if local && e.Name() == agent.RequestFile {
			continue
		}
		if m == nil {
			// The ingest writes a file with the ending ".part" now, or it stopped at that time.
			st, err := e.Info()
			if err == nil && (!strings.HasSuffix(e.Name(), ".part") || time.Since(st.ModTime()) > 10*time.Minute) {
				log.Printf("agent file %q has no known name", e.Name())
				os.RemoveAll(path)
			}
			continue
		}
		// The ingest can replace the file at each moment. With a new name, this program reads and deletes the same file.
		mine := filepath.Join(dir, "reading-"+e.Name())
		if err := os.Rename(path, mine); err != nil {
			log.Printf("agent file: %v", err)
			continue
		}
		path = mine
		if err := a.takeFile(m[1]+m[3]+m[5], m[2]+m[4]+m[6], path, local); err != nil {
			log.Printf("agent file %s: %q", e.Name(), err)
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
	// If this file stops the program, it must not be there after the next start.
	if err := os.Remove(path); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	const limit = ingest.MaxReport + ingest.MaxReport/4 // The ingest writes the text again, and this can make it longer.
	if !st.Mode().IsRegular() || st.Size() > limit {
		return errors.New("this is not a normal file, or it is too large")
	}
	return json.NewDecoder(io.LimitReader(f, limit)).Decode(v)
}

func (a *App) takeFile(kind, key, path string, local bool) error {
	if local != (key == "0") {
		return errors.New("this file is in the wrong folder")
	}
	if kind == "image" {
		var rep agent.ImageReport
		if err := readSpoolFile(path, &rep); err != nil {
			return err
		}
		if err := rep.Check(); err != nil {
			if id, _, e := a.hostByToken(key, rep.Token); e == nil && agent.ImageID.MatchString(rep.ImageID) {
				a.db.Exec("UPDATE targets SET last_error=? WHERE host_id=? AND kind IN('image','dir') AND image_id=?", "Bilgewatch refused the list of the agent: "+err.Error(), id, rep.ImageID)
			}
			return err
		}
		return a.takeImage(key, rep)
	}
	var rep agent.Report
	if err := readSpoolFile(path, &rep); err != nil {
		return err
	}
	rep.IP = ingest.ClientAddress(rep.IP)
	if kind != "refused" {
		if err := rep.Check(local); err != nil {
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
	if local && kind != "report" {
		return errors.New("the local agent only sends reports")
	}
	if kind == "refused" {
		if ingest.ClientAddress(rep.IP) == "" {
			return errors.New("the address is not valid")
		}
		var name, before string
		if err := a.db.QueryRow("SELECT name,refused_ip FROM hosts WHERE id=?", id).Scan(&name, &before); err != nil {
			return err
		}
		if _, err := a.db.Exec("UPDATE hosts SET refused_ip=?,refused_at=? WHERE id=?", rep.IP, common.Now(), id); err != nil || before != "" {
			return err // One entry is sufficient. If not, an attacker could fill the audit log.
		}
		return a.audit(byItself, "Report refused", fmt.Sprintf("%s sent a report from the new address %s", name, rep.IP))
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
	if id == 0 && token == "" { // The local agent. See takeFile.
		return 0, "active", nil
	}
	err = a.db.QueryRow("SELECT state FROM hosts WHERE id=? AND token=?", id, token).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		err = errors.New("this host is not registered anymore")
	}
	return id, state, err
}

var errNoReport = errors.New("there is no report from this host yet")

var errNoContents = errors.New("the agent did not send the contents of this target yet")

const maxHostSpace = 1 << 30

// takeImage keeps the contents of an image if the last report of the host has the image.
func (a *App) takeImage(key string, rep agent.ImageReport) error {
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
	if !slices.ContainsFunc(list.Contents(), func(im docker.Image) bool { return im.ImageID == rep.ImageID }) {
		return errors.New("the last report of the host does not have this image")
	}
	size := int64(len(rep.List) + len(rep.Programs))
	es, _ := os.ReadDir(filepath.Join(a.hostDir(id), "images"))
	for _, e := range es {
		if st, err := e.Info(); err == nil {
			size += st.Size()
		}
	}
	if size > maxHostSpace && id != 0 {
		a.db.Exec("UPDATE targets SET last_error=? WHERE host_id=? AND image_id=?", "The contents of the images of this host need too much space on the server, so Bilgewatch did not keep this list.", id, rep.ImageID)
		return errors.New("the host uses too much space")
	}
	_, before := os.Stat(a.hostImageFile(id, rep.ImageID))
	if err := os.MkdirAll(filepath.Join(a.hostDir(id), "images"), 0o700); err != nil {
		return err
	}
	if err := common.WritePrivate(a.hostImageFile(id, rep.ImageID), rep); err != nil {
		return err
	}
	// A scan that came before the contents failed. The sign "-" permits one more automatic scan.
	if _, err := a.db.Exec(`UPDATE targets SET sbom_id=image_id,last_error=CASE WHEN last_scan_at=0 THEN '' ELSE last_error END,
		tried_image_id=CASE WHEN ? AND tried_image_id<>'' THEN '-' ELSE tried_image_id END
		WHERE host_id=? AND kind IN('image','dir') AND image_id=?`, before != nil, id, rep.ImageID); err != nil {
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

func contentOf(rep agent.Report) string {
	updates := ""
	if rep.Updates.Good() { // A new update can correct a finding. See limitFixes.
		updates = fmt.Sprint(rep.Updates.Items)
	}
	if rep.Updates != nil {
		updates += fmt.Sprint(rep.Updates.Orphans, rep.Updates.Foreign)
	}
	// A check that starts or stops to work must be visible soon.
	updates += fmt.Sprint(rep.System != nil, rep.Signs != nil)
	if rep.System != nil {
		updates += fmt.Sprint(rep.System.Changed, rep.System.Unread, rep.System.More)
	}
	if len(rep.Signs) > 0 {
		updates += fmt.Sprint(rep.Signs)
	}
	updates += fmt.Sprint(rep.Services != nil, rep.Restarts != nil)
	if rep.Restarts != nil {
		updates += fmt.Sprint(rep.Restarts.Old, rep.Restarts.Unknown)
	}
	for _, f := range openDatabases(rep.Services) { // The other services change too often for a scan.
		updates += f.Pkg + f.Message
	}
	if rep.Hardening != nil {
		updates += fmt.Sprintf("%+v", *rep.Hardening)
		updates += fmt.Sprint(rep.Hardening.SSH != nil, rep.Hardening.Kernel != nil)
	}
	return common.HashOf(rep.Kernel + "\x00" + string(rep.Files["etc/os-release"]) + "\x00" + string(rep.Files["etc/debian_version"]) + "\x00" + string(rep.Files[agent.DpkgStatus]) + updates)
}

func (a *App) keepReport(id int64, rep agent.Report) error {
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	if err := os.MkdirAll(a.hostDir(id), 0o700); err != nil {
		return err
	}
	rep.Code = "" // The hash of the token stays: it shows that the file belongs to this host.
	if rep.Docker && rep.Inventory == nil {
		// Docker does not answer now. Keep the images and containers.
		if old, err := a.hostReport(id); err == nil {
			rep.Inventory = old.Inventory
			if b, err := json.Marshal(rep); err != nil || agent.ManyValues(b, agent.MaxValues) {
				rep.Inventory = nil // Together they are too large to read them again.
			}
		}
	}
	if err := errors.Join(common.WritePrivate(a.hostFile(id), rep), a.keepUpdates(id, rep)); err != nil {
		return err
	}
	if id == 0 {
		a.noteLocal(rep)
	}
	if _, err := a.db.Exec("UPDATE hosts SET hostname=?,kernel=?,os=?,last_ip=?,last_report=?,version=?,docker=?,docker_error=? WHERE id=?",
		rep.Hostname, rep.Kernel, systemName(rep), rep.IP, common.Now(), rep.Version, rep.Docker, rep.DockerError, id); err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, im := range rep.Contents() {
		keep[a.hostImageFile(id, im.ImageID)] = true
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
func (a *App) applyHost(id int64, rep agent.Report) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := common.Now()
	if id == 0 || !rep.HasPackages() { // The name of this server can change with HOST_LABEL. Without packages, a host is not a target.
		if _, err := tx.Exec(`UPDATE targets SET present=0,in_use=0,last_seen=CASE WHEN present=1 THEN ? ELSE last_seen END
			WHERE kind='host' AND host_id=?`, t, id); err != nil {
			return err
		}
	}
	if id != 0 {
		var x int
		if err := tx.QueryRow("SELECT 1 FROM hosts WHERE id=? AND state='active'", id).Scan(&x); errors.Is(err, sql.ErrNoRows) {
			return nil // An admin deleted the host at this moment.
		} else if err != nil {
			return err
		}
	}
	// The packages of the host have no image ID. A hash of the report has the same function.
	_, err = tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,in_use,first_seen,last_seen) SELECT id,'host',name,?1,1,?2,?2
		FROM (SELECT id,name FROM hosts UNION ALL SELECT 0,?4) WHERE id=?3 AND ?5
		ON CONFLICT(host_id,kind,name) DO UPDATE SET image_id=excluded.image_id,last_seen=excluded.last_seen,present=1,in_use=1`, contentOf(rep), t, id, a.cfg.HostLabel, rep.HasPackages())
	if err != nil {
		return err
	}
	if !rep.Docker || rep.Inventory != nil {
		if err := saveInventory(tx, id, rep.Inventory, t); err != nil {
			return err
		}
	}
	if err := saveDirs(tx, id, rep.Dirs, t); err != nil {
		return err
	}
	if !rep.Docker {
		if _, err := tx.Exec("UPDATE hosts SET dangling=0,dangling_size=0 WHERE id=?", id); err != nil {
			return err
		}
	}
	if id == 0 {
		if _, err := tx.Exec(`DELETE FROM scans WHERE status='queued' AND target_id IN(SELECT id FROM targets WHERE host_id=0
			AND present=0 AND kind NOT IN('registry','candidate'))`); err != nil {
			return err
		}
	}
	// A host can report other names each time. Its old targets and their scans must not fill the database.
	for _, q := range []string{
		"DELETE FROM scans WHERE status='queued' AND target_id IN(SELECT id FROM targets WHERE host_id=? AND present=0)",
		`DELETE FROM targets WHERE id IN(SELECT id FROM targets WHERE host_id=? AND present=0 AND kind<>'host'
			ORDER BY last_seen DESC,id LIMIT -1 OFFSET 500)`,
	} {
		if id == 0 {
			break
		}
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	if inv := rep.Inventory; inv != nil {
		if _, err := tx.Exec("UPDATE hosts SET dangling=?,dangling_size=? WHERE id=?", inv.Dangling, inv.DanglingSize, id); err != nil {
			return err
		}
	}
	for _, im := range rep.Contents() {
		_, err := os.Stat(a.hostImageFile(id, im.ImageID))
		if _, err := tx.Exec(`UPDATE targets SET sbom_id=CASE WHEN ? THEN image_id ELSE '' END
			WHERE host_id=? AND kind IN('image','dir') AND image_id=?`, err == nil, id, im.ImageID); err != nil {
			return err
		}
		if msg := rep.Failed[im.ImageID]; err != nil && msg != "" {
			if _, err := tx.Exec("UPDATE targets SET last_error=? WHERE host_id=? AND kind IN('image','dir') AND image_id=?", "The agent cannot read the contents: "+msg, id, im.ImageID); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if id == 0 { // Now the page can show the new data.
		a.mu.Lock()
		a.localAt = time.Now()
		a.mu.Unlock()
	}
	return errors.Join(a.queueReports(), a.snapshot())
}

// saveDirs writes the directories of one host. Their image ID is a hash of the list.
func saveDirs(tx *sql.Tx, host int64, dirs []docker.Image, t int64) error {
	if _, err := tx.Exec(`UPDATE targets SET last_seen=CASE WHEN present=1 THEN ? ELSE last_seen END,present=0,in_use=0
		WHERE kind='dir' AND host_id=?`, t, host); err != nil {
		return err
	}
	for _, d := range dirs {
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,in_use,first_seen,last_seen) VALUES(?,'dir',?,?,1,?,?)
			ON CONFLICT(host_id,kind,name) DO UPDATE SET image_id=excluded.image_id,present=1,in_use=1,last_seen=excluded.last_seen`, host, d.Name, d.ImageID, t, t); err != nil {
			return err
		}
	}
	return nil
}

// ownFile is false if the file is from a different host. After a restore, a number can have a new owner.
func (a *App) ownFile(id int64, token string) bool {
	if id == 0 {
		return token == ""
	}
	var x int
	return a.db.QueryRow("SELECT 1 FROM hosts WHERE id=? AND token=?", id, token).Scan(&x) == nil
}

func (a *App) hostReport(id int64) (rep agent.Report, err error) {
	b, err := os.ReadFile(a.hostFile(id))
	if errors.Is(err, os.ErrNotExist) {
		return rep, errNoReport
	} else if err != nil {
		return rep, err
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return rep, err
	}
	if !a.ownFile(id, rep.Token) {
		return agent.Report{}, errNoReport
	}
	return rep, nil
}

func (a *App) hostImage(id int64, image string) (rep agent.ImageReport, err error) {
	b, err := os.ReadFile(a.hostImageFile(id, image))
	if errors.Is(err, os.ErrNotExist) {
		return rep, errNoContents
	} else if err != nil {
		return rep, err
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return rep, err
	}
	if !a.ownFile(id, rep.Token) {
		return agent.ImageReport{}, errNoContents
	}
	return rep, nil
}

func (a *App) hostContainer(id int64, name string) (c docker.ContainerInfo, err error) {
	rep, err := a.hostReport(id)
	if err != nil {
		return c, err
	}
	if rep.Inventory != nil {
		for _, c := range rep.Inventory.Containers {
			if c.Name == name {
				return c, nil
			}
		}
	}
	return c, docker.ErrNotFound
}

// enrollHost uses a code one time. The host stays without a scan until an admin accepts it.
func (a *App) enrollHost(code string, rep agent.Report) error {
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
	if err := tx.QueryRow("DELETE FROM host_codes WHERE hash=? AND until>? RETURNING created_by", code, common.Now()-60).Scan(&by); err != nil {
		return errors.New("the code is not valid or too old")
	}
	var id int64
	if err := tx.QueryRow("INSERT INTO hosts(name,hostname,token,ip,code_by,enrolled_at) VALUES(?,?,?,?,?,?) RETURNING id", rep.Hostname, rep.Hostname, rep.Token, rep.IP, by, common.Now()).Scan(&id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return errors.Join(a.keepReport(id, rep), a.writeAuth(), a.audit(byItself, "Host registered", fmt.Sprintf("%s from %s, with a code of %s", rep.Hostname, rep.IP, by)))
}

// hostRoot unpacks the last package list, so that Trivy can read it like the files of a server.
func (a *App) hostRoot(id int64, tmp string) (root string, rep agent.Report, err error) {
	rep, err = a.hostReport(id)
	if err != nil {
		return "", rep, err
	}
	if !rep.HasPackages() { // A new report came during the scan. An empty result would close all findings.
		return "", rep, errors.New("the server does not send its packages anymore")
	}
	rep.Files[agent.DpkgStatus] = kernelSourceName(rep.Files[agent.DpkgStatus], rep.Kernel)
	root = filepath.Join(tmp, "root")
	for name := range agent.Files { // The names are from this program, not from the report.
		if rep.Files[name] == nil {
			continue
		}
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", rep, err
		}
		if err := os.WriteFile(p, rep.Files[name], 0o600); err != nil {
			return "", rep, err
		}
	}
	return root, rep, nil
}

var signedKernel = regexp.MustCompile(`(?m)^Source: linux-signed-\S+ \(([^+)]+)\+([^)]+)\)$`)

// kernelSourceName changes the source of the running Debian kernel from "linux-signed-amd64 (6.12.122+1)" to
// "linux (6.12.122-1)". The vulnerability data only has the second name, so Trivy finds nothing with the first one.
func kernelSourceName(status []byte, kernel string) []byte {
	before, rest, ok := bytes.Cut(status, []byte("Package: linux-image-"+kernel+"\n"))
	if !ok {
		return status
	}
	pkg, after, _ := bytes.Cut(rest, []byte("\n\n"))
	return slices.Concat(before, []byte("Package: linux-image-"+kernel+"\n"), signedKernel.ReplaceAll(pkg, []byte("Source: linux ($1-$2)")), []byte("\n\n"), after)
}

func isSilent(version string, last int64) bool {
	if agent.Number(version) < 7 {
		return common.Now()-last > silentOld*3600
	}
	return common.Now()-last > silentHours*3600
}

func (a *App) hostProblems(add func(link, name, f string, args ...any)) error {
	const lost = "The host %s does not send its packages anymore, so Bilgewatch does not examine them."
	var here bool
	if err := a.db.QueryRow("SELECT EXISTS(SELECT 1 FROM targets WHERE host_id=0 AND " + lostHost + ")").Scan(&here); err != nil {
		return err
	} else if here {
		add("#/hosts", "Hosts", lost, a.cfg.HostLabel)
	}
	if a.cfg.AgentURL == "" {
		var n int
		if err := a.db.QueryRow("SELECT COUNT(*) FROM hosts").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			add("#/hosts", "Hosts", "Agents are off, but there are %d other hosts. Their data does not change anymore.", n)
		}
		return nil
	}
	hs, err := rows(a.db, `SELECT name,state,refused_ip,last_report,docker_error,version,
		EXISTS(SELECT 1 FROM targets t WHERE t.host_id=hosts.id AND t.kind='host' AND t.present=0) lost FROM hosts ORDER BY name`)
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
		case isSilent(h["version"].(string), last):
			add("#/hosts", "Hosts", "The host %s sent no report since %s.", name, time.Unix(last, 0).Format("2006-01-02 at 15:04"))
		case h["lost"] == int64(1): // For example if an attacker deletes the package list to hide.
			add("#/hosts", "Hosts", lost, name)
		case h["docker_error"] != "":
			add("#/hosts", "Hosts", "Docker on the host %s does not answer to the agent: %s", name, h["docker_error"])
		}
	}
	return nil
}

// ---- API ----

func (a *App) getHosts(_ http.ResponseWriter, r *http.Request) (any, error) {
	hs, err := rows(a.db, `SELECT h.id,h.name,h.hostname,h.state,h.ip,h.last_ip,h.pin_ip,h.refused_ip,h.refused_at,h.os,h.kernel,
		h.code_by,h.enrolled_at,h.accepted_by,h.accepted_at,h.last_report,h.docker,h.version,h.docker_error,
		COALESCE(hr.exposure,'') exposure,COALESCE(hr.weight,'') weight,h.version NOT LIKE ?||'-%' old,
		(SELECT COUNT(*) FROM targets i WHERE i.host_id=h.id AND i.kind='image' AND i.present=1) images,
		(SELECT COUNT(*) FROM targets i WHERE i.host_id=h.id AND i.kind='container' AND i.present=1) containers,
		t.id target_id,t.pkg_count FROM hosts h LEFT JOIN targets t ON t.host_id=h.id AND t.kind='host' AND t.present=1
			LEFT JOIN host_ratings hr ON hr.host_id=h.id ORDER BY h.state DESC,h.name`, agent.Protocol)
	for _, h := range hs {
		h["no_packages"] = a.readUpdates(h["id"].(int64)).NoPackages
		h["behind"], h["silent"] = agent.Behind(h["version"].(string)), isSilent(h["version"].(string), h["last_report"].(int64))
	}
	out := map[string]any{"on": a.cfg.AgentURL != "", "items": hs}
	if err == nil {
		out["local"], err = a.localHost()
	}
	if err == nil {
		out["findings"], err = rows(a.db, `SELECT t.host_id,COUNT(CASE WHEN f.sev=4 THEN 1 END) critical,
			COUNT(CASE WHEN f.sev=3 THEN 1 END) high,COUNT(DISTINCT CASE WHEN `+urgent+" THEN f.rule||' '||t.id END) urgent"+
			fromOpen+open+scopeSQL(r.URL.Query().Get("scope"))+" GROUP BY t.host_id")
	}
	if err == nil { // Without this, a host with images that nobody examined looks safe.
		out["unchecked"], err = rows(a.db, `SELECT t.host_id,COUNT(*) n FROM targets t WHERE t.present=1 AND t.kind<>'candidate'
			AND (t.enabled=0 AND t.kind='host' OR t.enabled=1 AND (t.last_scan_at=0 OR t.last_error<>'' OR t.warning<>''))`+scopeSQL(r.URL.Query().Get("scope"))+scopeSQL(a.setting("scan_scope"))+" GROUP BY t.host_id")
	}
	if err == nil && a.cfg.AgentURL != "" {
		out["update"], err = agentCommand(a.cfg.AgentURL, "", "update")
	}
	return out, err
}

// localHost describes this server like the other hosts. Its data comes from the last report of the local agent.
func (a *App) localHost() (map[string]any, error) {
	rep, err := a.hostReport(0)
	if err != nil && !errors.Is(err, errNoReport) {
		return nil, err
	}
	h, err := row(a.db, `SELECT 0 id,'active' state,
		(SELECT COUNT(*) FROM targets WHERE host_id=0 AND kind='image' AND present=1) images,
		(SELECT COUNT(*) FROM targets WHERE host_id=0 AND kind='container' AND present=1) containers,
		(SELECT id FROM targets WHERE host_id=0 AND kind='host' AND present=1) target_id,
			(SELECT pkg_count FROM targets WHERE host_id=0 AND kind='host' AND present=1) pkg_count,
			COALESCE((SELECT exposure FROM host_ratings WHERE host_id=0),'') exposure,
			COALESCE((SELECT weight FROM host_ratings WHERE host_id=0),'') weight`)
	if err != nil {
		return nil, err
	}
	h["no_packages"] = err == nil && !rep.HasPackages() && rep.Kernel != ""
	h["name"], h["kernel"], h["docker"], h["docker_error"], h["os"], h["last_report"] = a.cfg.HostLabel, rep.Kernel, common.BoolInt(rep.Docker), rep.DockerError, systemName(rep), 0
	if st, err := os.Stat(a.hostFile(0)); err == nil {
		h["last_report"] = st.ModTime().Unix()
		h["silent"] = common.BoolInt(time.Since(st.ModTime()) > agent.LocalSilent)
	}
	return h, nil
}

func systemName(rep agent.Report) string {
	if m := prettyName.FindSubmatch(rep.Files["etc/os-release"]); m != nil {
		return strings.ToValidUTF8(string(m[1]), "")
	}
	return ""
}

func (a *App) postHostCode(_ http.ResponseWriter, r *http.Request) (any, error) {
	if a.cfg.AgentURL == "" {
		return nil, bad("Agents are off. Set AGENT_URL in the .env file.")
	}
	var n int
	if err := a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM hosts WHERE state='pending')+(SELECT COUNT(*) FROM host_codes
		WHERE until>?)`, common.Now()).Scan(&n); err != nil {
		return nil, err
	}
	if n >= maxPending {
		return nil, bad("Too many hosts or codes wait. Accept or delete some hosts first.")
	}
	code, until := rand.Text(), common.Now()+codeMinutes*60
	if _, err := a.db.Exec("INSERT INTO host_codes(hash,until,created_by) VALUES(?,?,?)", common.HashOf(code), until, a.user(r)); err != nil {
		return nil, err
	}
	note(r, "Valid for %d minutes", codeMinutes)
	if err := a.writeAuth(); err != nil {
		return nil, err
	}
	cmd, err := agentCommand(a.cfg.AgentURL, "echo "+code+" | ", "install "+a.cfg.AgentURL)
	return map[string]any{"until": until, "minutes": codeMinutes, "command": cmd}, err
}

// agentCommand loads the agent, compares its checksum and starts it. The checksum comes from this program
// and not from the ingest, so a changed ingest cannot give a different file to a server.
// It works in the home directory: other users can write to /tmp, or programs cannot start there.
// The code goes through input: other users can see the arguments of a command, and sudo writes them to its log.
func agentCommand(url, input, args string) (string, error) {
	hash, err := selfHash()
	return fmt.Sprintf("cd ~ && curl -fsSo %[1]s %[2]s/agent/%[1]s && echo '%[3]s  %[1]s' | sha256sum -c && chmod +x %[1]s && %[4]ssudo ./%[1]s %[5]s", "bilgewatch-agent", url, hash, input, args), err
}

var selfHash = sync.OnceValues(func() (string, error) { return agent.FileHash("/proc/self/exe") })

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
		Forget    bool    `json:"forget"`     // Remove the message about the refused address.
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
		if err := tx.QueryRow(`SELECT (SELECT COUNT(*) FROM hosts
			WHERE name=?1 COLLATE NOCASE AND id<>?2 AND state='active')+(SELECT COUNT(*) FROM targets
			WHERE kind='host' AND name=?1 COLLATE NOCASE AND host_id<>?2)`, name, id).Scan(&used); err != nil {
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
		if !*in.PinIP {
			exec("UPDATE hosts SET refused_ip='',refused_at=0 WHERE id=?", id)
		}
		changes = append(changes, map[bool]string{true: "only the known address is permitted", false: "each address is permitted"}[*in.PinIP])
	}
	if in.Forget && refused != "" {
		exec("UPDATE hosts SET refused_ip='',refused_at=0 WHERE id=?", id)
		changes = append(changes, "message about the address "+refused+" removed")
	}
	if in.RefusedIP != "" {
		if in.RefusedIP != refused {
			return nil, bad("The address changed again. Load the page again.")
		}
		exec("UPDATE hosts SET ip=refused_ip,refused_ip='',refused_at=0 WHERE id=?", id)
		changes = append(changes, "address "+refused+" permitted")
	}
	if in.Accept && state != "active" {
		t := common.Now()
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
			if err := a.db.QueryRow("SELECT id FROM targets WHERE host_id=? AND kind='host' AND present=1", id).Scan(&target); errors.Is(err, sql.ErrNoRows) {
				return okay, nil // A host without packages
			} else if err != nil {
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
	ts, derr := rows(a.db, "DELETE FROM targets WHERE host_id=? RETURNING id", id)
	_, rerr := a.db.Exec("DELETE FROM host_ratings WHERE host_id=?", id)
	err = errors.Join(err, derr, rerr, dropLabels(a.db, id), dropOldTags(a.db))
	for _, t := range ts {
		os.Remove(a.reportPath(t["id"].(int64)))
	}
	a.hostMu.Lock()
	defer a.hostMu.Unlock()
	return okay, errors.Join(err, os.RemoveAll(a.hostDir(id)), a.snapshot())
}
