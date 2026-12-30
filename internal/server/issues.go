package server

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// A finding is one problem. An issue is a combination of findings that gives an attacker a way in or a way on.
// Bilgewatch calculates the issues from the open findings for each request, so an exception or a fix has an effect immediately.

type issue struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	Sev      int        `json:"sev"`
	Title    string     `json:"title"`
	Text     string     `json:"text"`
	Next     string     `json:"next"`
	TargetID int64      `json:"target_id"`
	Target   string     `json:"target"`
	HostID   int64      `json:"host_id"`
	Project  string     `json:"project"`
	Reach    string     `json:"reach"` // "open", "maybe", or empty if the issue is not about a container
	Since    int64      `json:"since"`
	Onward   []neighbor `json:"onward"`  // What an attacker can connect to from this container.
	Service  string     `json:"service"` // The package of the service on a host
	Ports    string     `json:"ports"`   // The open ports of this service
	Rating   string     `json:"rating"`  // Why the rating of the host changed the severity.
	Evidence []evidence `json:"evidence"`
}

// evidence links to the findings of an issue. The query has the same names as the list of findings.
type evidence struct {
	Text     string            `json:"text"`
	TargetID int64             `json:"target_id"`
	Query    map[string]string `json:"query"`
}

// control: with this setting, an attacker in the container can take control of the host.
const control = "(f.rule IN('CTR-001','CTR-002') OR f.rule IN('CTR-003','CTR-005') AND f.sev>=3 OR f.rule='CTR-004' AND f.location='pid')"

// issueFindings has each finding that can be a part of an issue. Most findings are not in it. With many hosts, it is much
// faster to get these few through the indexes than to read all findings. CROSS JOIN tells SQLite to start with the rules.
// Each condition in issueNumbers must have its findings here.
const issueFindings = `WITH hit AS MATERIALIZED (SELECT f.id FROM rules r CROSS JOIN findings f INDEXED BY findings_rule ON f.rule=r.id
		WHERE (r.kev=1 OR r.epss>=0.1) AND f.class='vuln' AND ` + urgent + open + `
	UNION SELECT f.id FROM findings f INDEXED BY findings_open WHERE f.sev=4 AND f.class='vuln' AND f.fixed<>''` + open + `
	UNION SELECT f.id FROM findings f INDEXED BY findings_other WHERE f.class<>'vuln'` + open + `)`

// issueNumbers has one line for each target with such findings. The table x has the conditions, so that SQLite calculates
// each one only one time for each finding.
const issueNumbers = issueFindings + `,x AS MATERIALIZED (SELECT f.target_id,f.rule,f.sev,f.first_seen,f.class='compromise' AND f.sev>=3 sign,
		f.class='vuln' AND ` + urgent + ` urgent,f.class='vuln' AND ` + remote + ` remote,f.fixed<>'' fix,f.sev=4 worst,` + urgentAt + ` urgent_at,
		f.class='secret' secret,` + control + ` control,f.rule='CTR-006' AND f.sev>=3 db,
		f.rule IN('HST-001','HST-002','HST-003') AND f.sev>=2 login
		FROM hit CROSS JOIN findings f ON f.id=hit.id JOIN rules r ON r.id=f.rule)
	SELECT target_id,COUNT(CASE WHEN sign THEN 1 END) signs,MIN(CASE WHEN sign THEN first_seen END) signs_at,
	COUNT(DISTINCT CASE WHEN urgent AND remote THEN rule END) urgent,MIN(CASE WHEN urgent AND remote THEN urgent_at END) urgent_at,
	COUNT(DISTINCT CASE WHEN urgent AND fix THEN rule END) urgent_fix,MIN(CASE WHEN urgent AND fix THEN urgent_at END) urgent_fix_at,
	COUNT(DISTINCT CASE WHEN worst AND fix AND remote THEN rule END) critical,MIN(CASE WHEN worst AND fix AND remote THEN first_seen END) critical_at,
	COUNT(CASE WHEN secret THEN 1 END) secrets,MIN(CASE WHEN secret THEN first_seen END) secrets_at,
	COUNT(CASE WHEN control THEN 1 END) control,MIN(CASE WHEN control THEN first_seen END) control_at,
	COUNT(CASE WHEN db THEN 1 END) db,MIN(CASE WHEN db THEN first_seen END) db_at,
	COUNT(CASE WHEN login THEN 1 END) login,MIN(CASE WHEN login THEN first_seen END) login_at,MAX(CASE WHEN login AND sev>=3 THEN 1 ELSE 0 END) root_login
	FROM x GROUP BY target_id`

func (a *App) issues(scope string) ([]issue, error) {
	out := []issue{}
	ratings, err := a.ratings()
	if err != nil {
		return nil, err
	}
	list, err := rows(a.db, issueNumbers)
	if err != nil {
		return nil, err
	}
	numbers := map[int64]map[string]any{} // For each target
	for _, g := range list {
		numbers[g["target_id"].(int64)] = g
	}
	single, err := rows(a.db, "SELECT t.id,t.name,t.kind,t.host_id,t.project FROM targets t WHERE t.present=1 AND t.enabled=1"+scope)
	if err != nil {
		return nil, err
	}
	i64 := func(v any) int64 { n, _ := v.(int64); return n }
	add := func(t map[string]any, kind string, sev int, since int64, title, text, next string, ev ...evidence) {
		id := i64(t["id"])
		name, _ := t["name"].(string)
		project, _ := t["project"].(string)
		reach, _ := t["reach"].(string)
		sev, rating := ratings[i64(t["host_id"])].rate(kind, sev)
		out = append(out, issue{fmt.Sprintf("%s-%d", kind, id), kind, sev, title, text, next, id, name, i64(t["host_id"]), project, reach, since, nil, "", "", rating, ev})
	}
	services, err := a.exposedServices(scope)
	if err != nil {
		return nil, err
	}
	inService := map[int64]map[string]bool{} // The urgent CVEs with a fix that already have an issue of their service
	for _, s := range services {
		what, n, since, sev, q := "urgent CVE", len(s.urgent), s.urgentAt, sevCritical, map[string]string{"urgent": "1", "class": "vuln", "from": "network", "pkg": s.pkg}
		if n == 0 {
			what, n, since, sev, q = "critical CVE", len(s.critical), s.criticalAt, sevHigh, map[string]string{"sev": "4", "class": "vuln", "fix": "yes", "from": "network", "pkg": s.pkg}
		}
		next := "Install the package updates on the host, then restart the service."
		if len(s.fixed) == 0 {
			next = "There is no fix yet. Permit access only from your own network, or stop the service if nobody uses it."
		}
		add(map[string]any{"id": s.target, "name": s.name, "host_id": s.host, "reach": "open"}, "service", sev, since, "An attacker can get into a service of the host",
			"The service has an open port, and its package has a dangerous vulnerability. Bilgewatch does not know the rules of a firewall.", next, evidence{plural(int64(n), what) + " in " + s.pkg, s.target, q})
		x := &out[len(out)-1]
		x.ID, x.Service, x.Ports = x.ID+"-"+s.pkg, s.pkg, s.ports
		if inService[s.target] == nil {
			inService[s.target] = map[string]bool{}
		}
		for _, rule := range s.urgent {
			if slices.Contains(s.fixed, rule) {
				inService[s.target][rule] = true
			}
		}
	}
	for _, t := range single {
		id := i64(t["id"])
		found := numbers[id]
		if n := i64(found["signs"]); n > 0 {
			add(t, "attack", sevCritical, i64(found["signs_at"]), "There are signs of an attack", "Bilgewatch found traces that are usual after an attack.",
				"Examine the signs before you change anything. Do not delete the files, because they are evidence.",
				evidence{plural(n, "sign") + " of an attack", id, map[string]string{"class": "compromise", "sev": "4,3"}})
		}
		if n := i64(found["urgent_fix"]); n > int64(len(inService[id])) && t["kind"] == "host" {
			add(t, "host", sevHigh, i64(found["urgent_fix_at"]), "The host has urgent vulnerabilities with a fix", "Attackers use these vulnerabilities, or an attack is probable. The packages are on the host, not in a container.",
				"Install the package updates on the host. The page \"Missing updates\" shows them.",
				evidence{plural(n, "urgent CVE") + " with a fix", id, map[string]string{"urgent": "1", "class": "vuln", "fix": "yes"}})
		}
	}
	dbs, err := rows(a.db, `SELECT f.target_id,f.rule,GROUP_CONCAT(f.pkg) ports,COUNT(*) n,MIN(f.first_seen) since
		FROM findings f INDEXED BY findings_other WHERE f.class<>'vuln' AND f.rule IN('HST-005','HST-006')`+open+" GROUP BY 1,2 ORDER BY 2 DESC")
	if err != nil {
		return nil, err
	}
	for _, f := range dbs {
		i := slices.IndexFunc(single, func(t map[string]any) bool { return t["id"] == f["target_id"] })
		if i < 0 {
			continue // Not in the filter
		}
		t, id, rule, n := maps.Clone(single[i]), i64(f["target_id"]), f["rule"].(string), i64(f["n"])
		t["reach"] = "open"
		title, text, next, service := "A database of the host is open to the network", "Other computers can connect directly to the service. Bilgewatch does not know the rules of a firewall.",
			"Let the service listen only on 127.0.0.1, or permit only the necessary addresses in a firewall.", plural(n, "database")
		if n == 1 {
			service = databasePorts[strings.TrimSuffix(f["ports"].(string), "/tcp")]
		}
		if rule == "HST-006" {
			title, text = "An attacker can control the host through the Docker API", "Each computer that can connect to this port can start a container with all rights. Bilgewatch does not know the rules of a firewall."
			next, service = "Turn off the port of the Docker API. To use Docker from a different computer, use SSH.", "Docker API"
		}
		add(t, "port", hardeningRules[rule].sev, i64(f["since"]), title, text, next, evidence{plural(n, "open port"), id, map[string]string{"rule": rule}})
		x := &out[len(out)-1]
		x.ID, x.Service, x.Ports = x.ID+"-"+rule, service, portText(strings.Split(f["ports"].(string), ","))
	}
	ports, err := a.sshPorts()
	if err != nil {
		return nil, err
	}
	for _, t := range single {
		id, host := i64(t["id"]), i64(t["host_id"])
		found := numbers[id]
		n := i64(found["login"])
		if t["kind"] != "host" || n == 0 || ports[host] == "" || ratings[host].Exposure != "internet" {
			continue
		}
		sev := sevMedium // The rating "internet" adds one level.
		if i64(found["root_login"]) == 1 {
			sev = sevHigh
		}
		t["reach"] = "open"
		add(t, "login", sev, i64(found["login_at"]), "An attacker can try passwords on the SSH server", "You rated the host as open to the internet, and its SSH server accepts passwords. Bilgewatch does not know the rules of a firewall.",
			"Permit only a login with a key, or permit SSH only from your own network.", evidence{plural(n, "setting") + " of SSH", id, map[string]string{"class": "hardening", "rule": "HST-001,HST-002,HST-003", "sev": "4,3,2"}})
		x := &out[len(out)-1]
		x.Service, x.Ports = "SSH", ports[host]
	}
	// A local port is only possibly open: a reverse proxy can publish it. The user can answer this for each container.
	cons, err := rows(a.db, `SELECT t.id,t.name,t.host_id,t.project,t.exposed,COALESCE(i.id,0) image_id,
		COALESCE(`+strings.ReplaceAll(eolPast, "t.", "i.")+`,0) eol
		FROM targets t LEFT JOIN reach re ON re.target_id=t.id
		LEFT JOIN targets i ON i.host_id=t.host_id AND i.kind='image' AND i.name=t.image_name AND i.present=1 AND i.enabled=1
		WHERE t.kind='container' AND t.present=1 AND t.enabled=1 AND t.running>0 AND (t.exposed=1 OR re.port=? AND re.choice='')`+scope, portLocal)
	if err != nil {
		return nil, err
	}
	for _, t := range cons {
		id, image, isOpen := i64(t["id"]), i64(t["image_id"]), i64(t["exposed"]) == 1
		own, inImage := numbers[id], numbers[image]
		way, less := "The container is open to the network.", 0
		t["reach"] = "open"
		if !isOpen {
			way, less = "The container has a port on this server only, but a reverse proxy can publish it.", 1
			t["reach"] = "maybe"
		}
		ask := func(next string) string {
			if isOpen {
				return next
			}
			return next + " If no proxy publishes the container, mark it as internal."
		}
		var hole []evidence
		var since int64
		if n := i64(inImage["urgent"]); n > 0 {
			hole, since = []evidence{{plural(n, "urgent CVE") + " in the image", image, map[string]string{"urgent": "1", "class": "vuln", "from": "network"}}}, i64(inImage["urgent_at"])
		} else if n := i64(inImage["critical"]); n > 0 {
			hole, since = []evidence{{plural(n, "critical CVE") + " with a fix in the image", image, map[string]string{"sev": "4", "class": "vuln", "fix": "yes", "from": "network"}}}, i64(inImage["critical_at"])
		}
		old := evidence{"End of life software in the image", image, nil}
		if len(hole) > 0 && i64(t["eol"]) == 1 {
			hole = append(hole, old)
		}
		rights := evidence{plural(i64(own["control"]), "setting") + " with control of the host", id, map[string]string{"class": "container"}}
		// An issue starts when its last part starts.
		switch controls := i64(own["control"]) > 0; {
		case len(hole) > 0 && controls:
			add(t, "takeover", sevCritical-less, max(since, i64(own["control_at"])), "An attacker can get from the network to the host",
				way+" Its image has a dangerous vulnerability, and its settings give control of the host.", ask("Remove the settings first, then update the image."), append(hole, rights)...)
		case len(hole) > 0:
			sev := sevHigh
			if i64(inImage["urgent"]) > 0 {
				sev = sevCritical
			}
			add(t, "entry", sev-less, since, "An attacker can get into the container", way+" Its image has a dangerous vulnerability.", ask("Update the image, then create the container again."), hole...)
		case controls:
			add(t, "control", sevHigh-less, i64(own["control_at"]), "A container with a way in has control of the host", way+" One vulnerability in its software is sufficient to lose the full host.", ask("Remove the settings that give control of the host."), rights)
		}
		if n := i64(inImage["secrets"]); n > 0 {
			add(t, "secret", sevHigh-less, i64(inImage["secrets_at"]), "An attacker in the container finds secrets", way+" Its image contains keys or passwords.",
				ask("Make new keys and passwords, then remove the old ones from the image."), evidence{plural(n, "secret") + " in the image", image, map[string]string{"class": "secret"}})
		}
		if n := i64(own["db"]); n > 0 && isOpen {
			add(t, "database", sevHigh, i64(own["db_at"]), "A database or administration port is open to the network", "Other computers can connect directly to the service.",
				"Bind the port to 127.0.0.1, or remove it if only other containers use the service.", evidence{plural(n, "open port"), id, map[string]string{"rule": "CTR-006"}})
		}
		if i64(t["eol"]) == 1 && isOpen && len(hole) == 0 {
			add(t, "eol", sevMedium, 0, "Software without support is open to the network", way+" Its software gets no more security updates.",
				"Change to a version with support.", old)
		}
	}
	slices.SortFunc(out, func(x, y issue) int {
		return cmp.Or(cmp.Compare(y.Sev, x.Sev), slices.Index(issueKinds, x.Kind)-slices.Index(issueKinds, y.Kind), strings.Compare(x.Target, y.Target), cmp.Compare(x.TargetID, y.TargetID), strings.Compare(x.ID, y.ID))
	})
	return out, nil
}

// issueKinds has the most dangerous kind first.
var issueKinds = []string{"attack", "takeover", "entry", "service", "control", "secret", "port", "database", "login", "host", "eol"}

func plural(n int64, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func (a *App) getIssues(_ http.ResponseWriter, r *http.Request) (any, error) {
	list, err := a.issues(viewSQL(r.URL.Query()))
	if err != nil {
		return nil, err
	}
	near := map[int64]map[string][]neighbor{}
	for i, x := range list {
		if x.Reach == "" || x.Service != "" { // The issue is about a service of a host.
			continue
		}
		if near[x.HostID] == nil {
			if near[x.HostID], err = a.neighbors(x.HostID); err != nil {
				return nil, err
			}
		}
		list[i].Onward = near[x.HostID][x.Target]
	}
	return list, nil
}
