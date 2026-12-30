package server

import (
	"bilgewatch/web"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// TestUIServer shows the interface with fixed data for the tests in the folder "ui".
// It needs no Docker and no scanners. Without UI_ADDR, it does nothing.
func TestUIServer(t *testing.T) {
	addr := os.Getenv("UI_ADDR")
	if addr == "" {
		t.Skip("UI_ADDR is not set")
	}
	a, _ := testApp(t)
	a.cfg.AgentURL, a.cfg.AgentIn, a.cfg.AgentAuth, a.cfg.HostLabel = "https://agents.example.org", t.TempDir(), t.TempDir(), "docker-host"
	a.cfg.BackupDir = t.TempDir()
	if err := os.WriteFile(a.cfg.BackupDir+time.Now().Format("/bilgewatch-20060102-150405.db.gz"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := uiData(a); err != nil {
		t.Fatal(err)
	}
	t.Fatal(http.ListenAndServe(addr, a.routes(web.Files)))
}

// The users "nico" and "guest" have this password. The one-time code of the user "anna" is TESTCODE.
const uiPassword = "ui test password"

// The data has fixed numbers. If you change them, change the tests in ui/test_ui.py too.
func uiData(a *App) error {
	const day = 86400
	n := common.Now()
	date := func(days int) string { return time.Now().AddDate(0, 0, days).Format("2006-01-02") }
	exec := func(q string, args ...any) error {
		if _, err := a.db.Exec(q, args...); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
		return nil
	}
	type target struct {
		id                                                                       int
		kind, name, os, image, project, service, workdir, wanted, diffs, conList string
		running, inUse, exposed, eol, present                                    int
		state, origin, err                                                       string
	}
	for _, t := range []target{
		{id: 1, kind: "host", name: "docker-host", os: "debian 13", inUse: 1, present: 1},
		{id: 2, kind: "image", name: "node:20", os: "debian 12", diffs: "b1,n1", running: 1, inUse: 1, exposed: 1, present: 1, state: "available", origin: "registry",
			conList: `[{"name":"shop-web-1","state":"running","exposed":true}]`},
		{id: 3, kind: "image", name: "redis:7-alpine", os: "alpine 3.20", diffs: "r1", running: 1, inUse: 1, present: 1, state: "current", origin: "registry",
			conList: `[{"name":"shop-cache-1","state":"running","exposed":false}]`},
		{id: 4, kind: "image", name: "example/tool:1", os: "debian 12", diffs: "b1,t1", inUse: 1, present: 1, origin: "local", conList: `[{"name":"tool","state":"exited","exposed":false}]`},
		{id: 5, kind: "image", name: "debian:12", os: "debian 12", diffs: "b1", present: 1, state: "current", origin: "registry", conList: "[]"},
		{id: 6, kind: "image", name: "old/app:1", os: "debian 10", diffs: "o1", eol: 1, present: 1, origin: "local", conList: "[]", err: "the scan stopped"},
		{id: 7, kind: "registry", name: "ghcr.io/example/api:2", os: "alpine 3.22", diffs: "g1", inUse: 1, present: 1, conList: "[]"},
		{id: 8, kind: "container", name: "shop-web-1", image: "node:20", project: "shop", service: "web", workdir: "/srv/shop", wanted: "node:20", running: 1, inUse: 1, exposed: 1, present: 1},
		{id: 9, kind: "container", name: "shop-cache-1", image: "redis:7-alpine", project: "shop", service: "cache", workdir: "/srv/shop", running: 1, inUse: 1, present: 1},
		{id: 10, kind: "container", name: "tool", image: "example/tool:1", inUse: 1, present: 1},
		{id: 12, kind: "container", name: "lab", image: "example/tool:1", inUse: 1, present: 1},
		{id: 11, kind: "candidate", name: "node:24", os: "debian 13", diffs: "c1", conList: "[]"},
	} {
		if t.conList == "" {
			t.conList = "[]"
		}
		id, size := fmt.Sprintf("sha256:%d", t.id), t.id*50_000_000
		if t.kind == "container" || t.kind == "host" {
			size = 0
		}
		if err := exec(`INSERT INTO targets(id,kind,name,os,image_id,scanned_image_id,tried_image_id,image_name,project,service,workdir,wanted_image,diff_ids,containers,running,in_use,exposed,eol,present,update_state,origin,last_error,
			size,created,first_seen,last_seen,last_scan_at,pkg_count,sources,sbom_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'vuln,secret,misconfig,runtime',?)`,
			t.id, t.kind, t.name, t.os, id, id, id, t.image, t.project, t.service, t.workdir, t.wanted, t.diffs, t.conList, t.running, t.inUse, t.exposed, t.eol, t.present, t.state, t.origin, t.err,
			size, n-int64(t.id)*20*day, n-60*day, n, n-3600, 40, id); err != nil {
			return err
		}
		if err := exec("INSERT INTO scans(target_id,status,trigger,queued_at,started_at,finished_at,critical,high,medium) VALUES(?,'done','schedule',?,?,?,1,2,3)", t.id, n-3700, n-3650, n-3600); err != nil {
			return err
		}
	}
	for i := 1; i <= 60; i++ {
		// CVE 1 has known attacks, and CVE 2 has a high attack probability. The others are not urgent.
		id, epss := fmt.Sprintf("CVE-2026-%04d", i), 0.01
		if i == 2 {
			epss = 0.6
		}
		if err := exec(`INSERT INTO rules(id,class,title,description,url,refs,cwe,cvss,published,kev,epss) VALUES(?,'vuln',?,?,?,?,'CWE-79',7.5,'2026-02-03',?,?)`,
			id, fmt.Sprintf("Problem number %d in a library", i), "A long description of the problem.", "https://example.org/"+id, `["https://example.org/advisory"]`, i == 1, epss); err != nil {
			return err
		}
	}
	finding := func(target int, class, rule, pkg, eco, installed, fixed string, sev int, location, layer string, first, resolved int64) error {
		return exec(`INSERT INTO findings(target_id,fp,class,rule,pkg,eco,installed,fixed,status,sev,location,message,layer,first_seen,last_seen,resolved_at) VALUES(?,?,?,?,?,?,?,?,'affected',?,?,'',?,?,?,?)`,
			target, rule+pkg+location, class, rule, pkg, eco, installed, fixed, sev, location, layer, first, n, resolved)
	}
	var err error
	add := func(e error) {
		if err == nil {
			err = e
		}
	}
	for i := 1; i <= 60; i++ { // node:20 has all CVEs, and CVE 60 is resolved.
		fixed, resolved, first, sev := "", int64(0), n-30*day, 4-(i%4)
		if i%2 == 1 {
			fixed = "3.0.9"
		}
		if i == 60 {
			resolved = n - day
		}
		if i <= 2 {
			sev = 4
		}
		if i == 3 {
			first = n - day
		}
		layer := "b1"
		if i > 20 {
			layer = "n1"
		}
		add(finding(2, "vuln", fmt.Sprintf("CVE-2026-%04d", i), []string{"openssl", "zlib", "curl"}[i%3], "debian", "3.0.1", fixed, sev, "", layer, first, resolved))
	}
	for _, t := range []int{4, 5} { // The same base image.
		for i := 1; i <= 20; i++ {
			add(finding(t, "vuln", fmt.Sprintf("CVE-2026-%04d", i), []string{"openssl", "zlib", "curl"}[i%3], "debian", "3.0.1", "", max(1, 4-(i%4)), "", "b1", n-30*day, 0))
		}
	}
	add(finding(3, "vuln", "CVE-2026-0002", "redis", "binary", "7.0.1", "7.0.2", 3, "/usr/local/bin/redis-server", "r1", n-30*day, 0))
	add(finding(1, "vuln", "CVE-2026-0005", "openssl", "debian", "3.5.1", "3.5.2", 3, "", "", n-30*day, 0))
	add(exec("INSERT INTO rules(id,class,title,description,resolution) VALUES('private-key','secret','Private key','','Delete the file.'),('CTR-002','container','The container is privileged','It has all rights.','Remove the option.'),('DS-0002','misconfig','The user is root','','Set USER.')"))
	add(finding(4, "secret", "private-key", "", "", "", "", 3, "/app/key.pem", "t1", n-30*day, 0))
	add(finding(4, "misconfig", "DS-0002", "", "dockerfile", "", "", 3, "Dockerfile", "", n-30*day, 0))
	add(finding(10, "container", "CTR-002", "", "", "", "", 4, "HostConfig.Privileged", "", n-30*day, 0))
	add(exec("INSERT INTO rules(id,class,title,description,resolution) VALUES('IOC-001','compromise','A program in the container is not in its image','Somebody added it.','Examine it.')"))
	add(finding(10, "compromise", "IOC-001", "/usr/local/bin/tool", "", "", "", 2, "", "", n-30*day, 0))
	add(finding(10, "compromise", "IOC-001", "/tmp/.x/miner", "", "", "", 3, "", "", n-30*day, 0))
	add(exec("INSERT INTO rules(id,class,title,description,resolution) VALUES('HST-001','hardening','SSH permits a login with a password','Attackers try usual passwords.','Permit only keys.'),('HST-004','hardening','A protection of the kernel is off','It makes attacks more difficult.','Set the good value.'),('HST-005','hardening','A database of the server is open to the network','Other computers can connect.','Use 127.0.0.1.'),('HST-007','hardening','A service still uses an old version after an update','It started before the update.','Restart the service.')"))
	add(finding(1, "hardening", "HST-001", "PasswordAuthentication", "", "", "", 2, "", "", n-30*day, 0))
	add(finding(1, "hardening", "HST-004", "kernel.kptr_restrict", "", "", "", 1, "", "", n-30*day, 0))
	add(finding(1, "hardening", "HST-004", "fs.protected_symlinks", "", "", "", 1, "", "", n-30*day, 0))
	for _, t := range []int{1, 2, 4, 5} {
		for i, p := range []string{"openssl", "zlib", "curl", "bash"} {
			add(exec("INSERT INTO packages VALUES(?,?,'3.0.1','debian','','MIT',?,?)", t, p, []string{"b1", ""}[min(1, t%2)], []string{p, p, p, ""}[i]))
		}
	}
	add(exec("INSERT INTO packages VALUES(3,'redis','7.0.1','binary','/usr/local/bin/redis-server','','r1','')"))
	for _, l := range []struct {
		target, idx int
		diff, cmd   string
	}{{2, 0, "b1", "# debian.sh --arch 'amd64' out/ 'bookworm'"}, {2, 1, "n1", "RUN /bin/sh -c install node"}, {3, 0, "r1", "ADD alpine.tar.gz /"}, {4, 0, "b1", "# debian.sh --arch 'amd64' out/ 'bookworm'"}, {4, 1, "t1", "COPY . /app"}, {5, 0, "b1", "# debian.sh --arch 'amd64' out/ 'bookworm'"}} {
		add(exec("INSERT INTO layers VALUES(?,?,?,30000000,?,'2026-01-01T00:00:00Z')", l.target, l.idx, l.diff, l.cmd))
	}
	add(exec("INSERT INTO vectors VALUES('CVE-2026-0001','N'),('CVE-2026-0003','L')"))
	add(exec("INSERT INTO kev VALUES('CVE-2026-0001','2026-03-01',1,'Apply the update.')"))
	add(exec("INSERT INTO lifecycles VALUES('nodejs','20',?,'20.20.2'),('redis','7',?,'7.4.0')", date(-90), date(60)))
	add(exec("INSERT INTO target_products(target_id,name,version,product,cycle) VALUES(2,'Node.js','20.1.0','nodejs','20'),(3,'Redis','7.0.1','redis','7')"))
	add(exec("INSERT INTO upgrades VALUES(2,'node:24',0),(2,'node:22',1)"))
	add(finding(11, "vuln", "CVE-2026-0009", "openssl", "debian", "3.5.1", "", 2, "", "c1", n-day, 0))
	for i := -20; i < 0; i++ {
		add(exec("INSERT INTO snapshots VALUES(?,'all',?,30,20,10,40),(?,'in_use',?,20,10,5,30)", date(i), 25-i, date(i), 20-i))
	}
	add(exec("INSERT INTO ignores(rule,reason,created_by,created_at) VALUES('CVE-2026-0019','The code does not use this function.','nico',?)", n-day))
	add(exec("UPDATE targets SET enabled=0,excluded_reason='A test system.',excluded_by='nico',excluded_at=?,excluded_until=? WHERE id=12", n-day, n+30*day))
	add(exec("INSERT INTO audit(at,user,action,detail) VALUES(?,'nico','Exception added','CVE-2026-0019 for all targets, without an end date. Reason: The code does not use this function.'),(?,'','Scan started','All targets (9)')", n-day, n-2*day))
	add(exec(`INSERT INTO hosts(id,name,hostname,state,token,ip,last_ip,refused_ip,refused_at,os,kernel,code_by,enrolled_at,accepted_by,accepted_at,last_report) VALUES
		(1,'web1','web1','active','t1','192.0.2.7','192.0.2.7','198.51.100.4',?1,'Debian GNU/Linux 13 (trixie)','6.12.1-amd64','nico',?2,'nico',?2,?1),
		(2,'mail','mail','active','t2','2001:db8:1234:5678:9abc:def0:1234:5678','2001:db8:1234:5678:9abc:def0:1234:5678','',0,'Ubuntu 24.04.3 LTS','6.8.0-90-generic','nico',?2,'nico',?2,?2)`, n-3600, n-5*day))
	add(exec("INSERT INTO hosts(id,name,hostname,state,token,ip,last_ip,os,kernel,version,code_by,enrolled_at,accepted_by,accepted_at,last_report) VALUES(4,'shop','shop','active','t4','192.0.2.11','192.0.2.11','Debian GNU/Linux 13 (trixie)','6.12.1-amd64',?3||'-a-b','nico',?1,'nico',?1,?2)", n-day, n-60, agent.Protocol))
	add(exec("INSERT INTO hosts(id,name,hostname,token,ip,last_ip,os,kernel,code_by,enrolled_at,last_report) VALUES(3,'db1','db1','t3','192.0.2.9','192.0.2.9','Debian GNU/Linux 12 (bookworm)','6.1.0-30-amd64','nico',?1,?1)", n-120))
	add(exec("INSERT INTO targets(id,kind,name,host_id,os,in_use,first_seen,last_seen,last_scan_at,pkg_count,sources) VALUES(21,'host','web1',1,'debian 13',1,?1,?1,?1,412,'vuln'),(22,'host','mail',2,'ubuntu 24.04',1,?1,?1,?1,633,'vuln')", n-5*day))
	add(exec("INSERT INTO packages VALUES(21,'openssl','3.5.1','debian','','Apache-2.0','','openssl')"))
	add(finding(21, "hardening", "HST-007", "cron.service", "", "", "", 2, "", "", n-day, 0))
	add(finding(22, "hardening", "HST-005", "3306/tcp", "", "", "", 3, "", "", n-day, 0))
	// The host web1 has Docker, and a project and an image with the same names as this server.
	add(exec("UPDATE hosts SET docker=1,version=?,dangling=3,dangling_size=900000000 WHERE id=1", agent.Version()))
	add(exec(`INSERT INTO targets(id,kind,name,host_id,os,image_id,sbom_id,image_name,project,service,workdir,wanted_image,diff_ids,containers,running,in_use,update_state,origin,size,created,first_seen,last_seen,last_scan_at,pkg_count,sources) VALUES
		(31,'image','node:20',1,'debian 12','sha256:31','sha256:31','','','','','','b1,n1','[{"name":"shop-web-1","state":"running"}]',1,1,'available','registry',100000000,?1,?1,?1,?2,40,'vuln'),
		(32,'image','unused:1',1,'debian 12','sha256:32','sha256:32','','','','','','b1,u1','[]',0,0,'','registry',50000000,?1,?1,?1,?2,40,'vuln'),
		(33,'image','late:1',1,'','sha256:33','','','','','','','','[]',0,1,'','',50000000,?1,?1,?1,0,0,''),
		(34,'container','shop-web-1',1,'','c34','','node:20','shop','web','/opt/shop','node:20','','[]',1,1,'','',0,0,?1,?1,?2,0,'runtime')`, n-5*day, n-3600))
	add(exec("INSERT INTO scans(target_id,status,trigger,queued_at,started_at,finished_at) SELECT id,'done','new target',?1,?1,?1 FROM targets WHERE host_id>0 AND last_scan_at>0", n-3600))
	add(exec("UPDATE targets SET tried_image_id=image_id WHERE host_id>0"))
	add(finding(31, "vuln", "CVE-2026-0003", "openssl", "debian", "3.0.1", "3.0.9", 3, "", "b1", n-3*day, 0))
	add(finding(21, "vuln", "CVE-2026-0001", "openssl", "debian", "3.5.1", "3.5.2", 4, "", "", n-3*day, 0))
	add(finding(22, "vuln", "CVE-2026-0011", "openssl1.1", "debian", "1.1.1w-0+deb11u1", "", 3, "", "", n-3*day, 0))
	add(exec("UPDATE findings SET status='fixed in 3.5.6-1, not in the package sources' WHERE pkg='openssl1.1'"))
	add(finding(22, "vuln", "CVE-2026-0007", "zlib", "ubuntu", "1.3.0", "", 2, "", "", n-3*day, 0))
	add(a.keepReport(3, agent.Report{Token: "t3", Hostname: "db1", IP: "192.0.2.9", Kernel: "6.1.0-30-amd64", Version: agent.Version(), Files: map[string][]byte{"etc/os-release": []byte(`PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"`), "var/lib/dpkg/status": []byte("x")}}))
	// The settings of the containers on this server. The agent of the container "tool" is too old for the new fields.
	inv := &docker.Inventory{}
	for name, settings := range map[string]string{
		"shop-web-1":   `{"AppArmorProfile":"docker-default","Config":{"User":"node"},"HostConfig":{"NetworkMode":"shop","RestartPolicy":{"Name":"always"},"PortBindings":{"3000/tcp":[{"HostIp":"","HostPort":"3000"}]}},"NetworkSettings":{"Networks":{"shop":{}}}}`,
		"shop-cache-1": `{"AppArmorProfile":"docker-default","Config":{},"HostConfig":{"NetworkMode":"shop","ReadonlyRootfs":true,"RestartPolicy":{"Name":"always"},"PortBindings":{"6379/tcp":[{"HostIp":"127.0.0.1","HostPort":"6379"}]}},"NetworkSettings":{"Networks":{"shop":{}}}}`,
		"tool":         `{"HostConfig":{"Privileged":true}}`,
	} {
		c := docker.ContainerInfo{Name: name, Hash: name, Running: name != "tool"}
		add(json.Unmarshal([]byte(settings), &c.Inspect))
		inv.Containers = append(inv.Containers, c)
	}
	add(a.keepReport(0, agent.Report{Docker: true, Inventory: inv}))
	volumes := []*docker.UnusedVolumes{{Anonymous: 12, AnonymousSize: 3_000_000_000, Named: []docker.Volume{{Name: "old_db", Size: 700_000_000, Created: n - 90*day}, {Name: "new", Size: -1, Created: n}}}, {Anonymous: 0, Named: []docker.Volume{}}}
	for id, l := range []*agent.UpdateList{
		{Time: n - 3600, Items: []agent.AptUpdate{{Name: "curl", Installed: "8.14.1-2", Version: "8.14.1-2+deb13u2", Security: true}, {Name: "tzdata", Installed: "2026a-1", Version: "2026b-1"}}, Sources: []agent.Repository{{Site: "deb.debian.org", Suite: "trixie", Label: "Debian", Signed: n - 34*day, Seen: n - 3600}, {Site: "deb.debian.org", Suite: "trixie-security", Label: "Debian-Security", Signed: n - day, Until: n + 6*day, Seen: n - 3600}}},
		{Time: n - 9*day, Items: []agent.AptUpdate{{Name: "docker-ce", Installed: "5:28.0.1-1~debian.13~trixie", Version: "5:29.1.3-1~debian.13~trixie", Held: true}, {Name: "openssl", Installed: "3.5.1-1", Version: "3.5.2-1~deb13u1", Security: true}}, Orphans: []agent.Orphan{{Name: "libssl1.1", Version: "1.1.1w-0+deb11u1"}}, Sources: []agent.Repository{{Site: "deb.debian.org", Suite: "trixie", Label: "Debian", Signed: n - 34*day, Seen: n - 9*day}, {Site: "download.example.org", Suite: "trixie", Label: "Docker CE", Signed: n - 40*day, Seen: n - 30*day, Late: true}}},
	} {
		add(os.MkdirAll(a.hostDir(int64(id)), 0o700))
		services := [][]agent.Service{{{Proto: "tcp", Port: 22, Open: true, Unit: "ssh.service", Package: "openssh-server"}, {Proto: "tcp", Port: 9100, Open: true, Unit: "container"}, {Proto: "tcp", Port: 8000, Open: true}, {Proto: "tcp", Port: 5432, Unit: "postgresql@17-main.service", Package: "postgresql-17"}},
			{{Proto: "tcp", Port: 443, Open: true, Unit: "tunnel.service", Package: "openssl"}, {Proto: "tcp", Port: 80, Open: true, Unit: "tunnel.service", Package: "openssl"}}}[id]
		add(a.keepUpdates(int64(id), agent.Report{Services: services, Token: []string{"", "t1"}[id], Updates: l, Inventory: &docker.Inventory{Volumes: volumes[id]}, Kernel: "6.12.1-amd64",
			Programs: [][]agent.Program{{{Path: "/usr/local/bin/cup", Time: n - 30*day}}, {{Path: "/usr/local/bin/caddy", Time: n - 90*day, Module: "example.org/caddy", Version: "v2.9.1"}, {Path: "/opt/tool/tool", Time: n}, {Path: "/snap/lxd", Time: n, Version: "5.21.4"}}}[id],
			Files:    map[string][]byte{"var/lib/dpkg/status": []byte("Package: linux-image-6.12." + []string{"1", "9"}[id] + "-amd64\nStatus: install ok installed\nVersion: 6.12.9-1\n\n")}}))
	}
	add(exec("INSERT INTO host_groups(id,parent_id,name) VALUES(1,0,'Customer A'),(2,1,'Cloud'),(3,1,'Office'),(4,0,'Customer B')"))
	add(exec("INSERT INTO group_hosts VALUES(1,2),(2,3)"))
	add(exec("INSERT INTO tags(id,name) VALUES(1,'extranet'),(2,'web server')"))
	add(exec("INSERT INTO host_tags VALUES(1,1),(1,2),(2,1)"))
	add(exec("INSERT INTO reach VALUES(8,2,''),(9,1,''),(34,1,'')"))
	add(exec("INSERT INTO image_notices VALUES(3,?,'This registry is no longer maintained.')", n))
	// Long texts, as real images have them. They must not take the space of the other columns.
	long := strings.Repeat("/usr/share/dotnet/sdk/packages/a-very-long-folder", 4)
	add(exec("UPDATE findings SET message=? WHERE rule='DS-0002'", "Add a USER instruction to the file. "+strings.Repeat("The program does not need the rights of root. ", 6)))
	add(exec("UPDATE findings SET location=? WHERE location LIKE '%redis-server'", long))
	add(exec("UPDATE packages SET location=? WHERE location LIKE '%redis-server'", long))
	add(exec("UPDATE targets SET note=? WHERE id=1", "3 CVEs of kernel packages that do not run are not in the findings. This command removes old kernels:\n$ apt-get autoremove --purge\n\nBilgewatch has no vulnerability data for these packages.\n- check-mk-agent 2.4.0p44-1\n- caddy 2.9.1"))
	add(exec("INSERT INTO targets(id,kind,name,present,first_seen,last_seen,last_scan_at,sources) VALUES(13,'container','gone-1',0,?1,?2,?2,'runtime')", n-9*day, n-2*day))
	_, e := a.users.Exec("UPDATE users SET password=?,last_login=?,created_at=?", hashPassword(uiPassword), n-3600, n-60*day)
	add(e)
	_, e = a.users.Exec("INSERT INTO users(name,role,code,code_until,created_at,created_by) VALUES('anna','reader',?,?,?,'nico'),('old','admin','x',?,?,'nico')", common.HashOf("TESTCODE"), n+day, n, n-day, n-9*day)
	add(e)
	add(applyIgnores(a.db, 0))
	add(exec("UPDATE urgent_since SET at=? WHERE finding_id IN(SELECT id FROM findings WHERE rule='CVE-2026-0002')", n-day)) // It became urgent yesterday.
	add(exec(`INSERT INTO settings VALUES('tool_trivy','0.77.0'),('tool_syft','1.58.0'),('latest_trivy','{"tag_name":"0.77.0","published_at":"2026-12-01T00:00:00Z"}'),('latest_syft','{"tag_name":"1.59.0","published_at":"2026-12-20T00:00:00Z"}')`))
	add(a.snapshot())
	add(a.setSetting("last_full_run", fmt.Sprint(n-3600)))
	return err
}
