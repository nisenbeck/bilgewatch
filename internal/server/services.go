package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// openPackages connects the services of the hosts that have an open port with their source packages. The findings of a
// host have the name of the source package, but a service only knows the package that contains its unit.
// ?1 is the result of openServices.
const openPackages = `WITH o AS MATERIALIZED (SELECT t.id target_id,p.eco,COALESCE(NULLIF(p.src,''),p.name) pkg,
	GROUP_CONCAT(DISTINCT s.value->>'port') ports
	FROM json_each(?1) s JOIN targets t ON t.kind='host' AND t.present=1 AND t.enabled=1 AND t.host_id=s.value->>'host'
	JOIN packages p ON p.target_id=t.id AND p.name=s.value->>'package' GROUP BY 1,2,3) `

type openService struct {
	Host    int64  `json:"host"`
	Package string `json:"package"`
	Port    string `json:"port"`
}

// openServices returns the services that other computers can open, for the query above. known has the hosts of which the
// services are known.
func (a *App) openServices() (list string, known map[int64]bool, err error) {
	hs, err := rows(a.db, "SELECT 0 id UNION ALL SELECT id FROM hosts WHERE state='active'")
	if err != nil {
		return "", nil, err
	}
	out := []openService{}
	known = map[int64]bool{}
	for _, h := range hs {
		id := h["id"].(int64)
		l := a.readUpdates(id).Services
		known[id] = l != nil
		for _, s := range l {
			if s.Open && s.Package != "" {
				out = append(out, openService{id, s.Package, fmt.Sprintf("%d/%s", s.Port, s.Proto)})
			}
		}
	}
	b, err := json.Marshal(out)
	return string(b), known, err
}

// sshPorts has the open ports of the SSH server for each host.
func (a *App) sshPorts() (map[int64]string, error) {
	list, _, err := a.openServices()
	if err != nil {
		return nil, err
	}
	var l []openService
	if err := json.Unmarshal([]byte(list), &l); err != nil {
		return nil, err
	}
	ports := map[int64][]string{}
	for _, s := range l {
		if s.Package == "openssh-server" && !slices.Contains(ports[s.Host], s.Port) {
			ports[s.Host] = append(ports[s.Host], s.Port)
		}
	}
	out := map[int64]string{}
	for h, p := range ports {
		out[h] = portText(strings.Join(p, ","))
	}
	return out, nil
}

// exposedService is a service of a host with a dangerous vulnerability.
type exposedService struct {
	target                  int64
	name, pkg, ports        string
	host                    int64
	urgent, critical, fixed []string // The CVEs. Each critical one has a fix.
	urgentAt, criticalAt    int64
}

// exposedServices uses the same rules as the issues for containers: a CVE counts if attacks are probable, or if it is
// critical and has a fix, and only if an attacker can use it from a different computer.
func (a *App) exposedServices(scope string) ([]*exposedService, error) {
	list, _, err := a.openServices()
	if err != nil {
		return nil, err
	}
	// CROSS JOIN: there are few services but many findings, so SQLite must start with the services.
	rs, err := rows(a.db, openPackages+`SELECT t.id,t.name,t.host_id,o.pkg,o.ports,f.rule,`+urgent+` urgent,f.sev=4
		AND f.fixed<>'' critical,f.fixed<>'' fixed,`+urgentAt+` urgent_at,
		f.first_seen
		FROM o CROSS JOIN targets t ON t.id=o.target_id CROSS JOIN findings f INDEXED BY findings_target ON f.target_id=o.target_id AND f.pkg=o.pkg AND f.eco=o.eco
			JOIN rules r ON r.id=f.rule
		WHERE f.class='vuln' AND (`+urgent+` OR f.sev=4 AND f.fixed<>'') AND `+remote+open+scope+` ORDER BY t.id,o.pkg,f.rule`, list)
	if err != nil {
		return nil, err
	}
	var out []*exposedService
	for _, r := range rs {
		id, pkg, rule := r["id"].(int64), r["pkg"].(string), r["rule"].(string)
		if n := len(out); n == 0 || out[n-1].target != id || out[n-1].pkg != pkg {
			out = append(out, &exposedService{target: id, name: r["name"].(string), host: r["host_id"].(int64), pkg: pkg, ports: portText(r["ports"].(string))})
		}
		x := out[len(out)-1]
		count := func(field string, to *[]string, first *int64, at any) {
			if r[field] != int64(1) {
				return
			}
			if !slices.Contains(*to, rule) {
				*to = append(*to, rule)
			}
			if t := at.(int64); *first == 0 || t < *first {
				*first = t
			}
		}
		var none int64
		count("urgent", &x.urgent, &x.urgentAt, r["urgent_at"])
		count("critical", &x.critical, &x.criticalAt, r["first_seen"])
		count("fixed", &x.fixed, &none, r["first_seen"])
	}
	return out, nil
}

// portText makes "22/tcp, 80/tcp" from the list of SQLite, with the lowest port first.
func portText(s string) string {
	l := strings.Split(s, ",")
	slices.SortFunc(l, naturalCompare)
	if len(l) > 5 {
		return fmt.Sprintf("%s and %d more", strings.Join(l[:5], ", "), len(l)-5)
	}
	return strings.Join(l, ", ")
}

// addPorts tells for each finding on a host if its package has a service with an open port. The interface shows a
// different text if the services of the host are not known.
func (a *App) addPorts(findings []map[string]any) error {
	if !slices.ContainsFunc(findings, func(f map[string]any) bool { return f["kind"] == "host" }) {
		return nil
	}
	list, known, err := a.openServices()
	if err != nil {
		return err
	}
	rs, err := rows(a.db, openPackages+"SELECT target_id,eco,pkg,ports FROM o", list)
	if err != nil {
		return err
	}
	ports := map[string]string{}
	key := func(target, eco, pkg any) string { return fmt.Sprint(target, "\x00", eco, "\x00", pkg) }
	for _, r := range rs {
		ports[key(r["target_id"], r["eco"], r["pkg"])] = portText(r["ports"].(string))
	}
	for _, f := range findings {
		if f["kind"] == "host" {
			f["ports"], f["services_known"] = ports[key(f["target_id"], f["eco"], f["pkg"])], known[f["host_id"].(int64)]
		}
	}
	return nil
}
