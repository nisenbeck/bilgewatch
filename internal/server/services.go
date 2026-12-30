package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// openPackages connects the services of the hosts that have an open port with their source packages. The findings of a
// host have the name of the source package, but a service only knows the package that contains its unit.
// ?1 is the list of openServices, and services has the positions in this list. A host can send very many packages with the
// same name, so the list has each package only one time, and the result does not repeat the ports.
// Without CAST, SQLite cannot make an index for the names of the result.
const openPackages = `WITH o AS MATERIALIZED (SELECT t.id target_id,p.eco,CAST(COALESCE(NULLIF(p.src,''),p.name) AS TEXT) pkg,
	GROUP_CONCAT(DISTINCT s.key) services
	FROM json_each(?1) s JOIN targets t ON t.kind='host' AND t.present=1 AND t.enabled=1 AND t.host_id=s.value->>'host'
	JOIN packages p ON p.target_id=t.id AND p.name=s.value->>'package' GROUP BY 1,2,3) `

// openService is a package of a host with all its open ports.
type openService struct {
	Host    int64  `json:"host"`
	Package string `json:"package"`
	ports   []string
}

type openList []openService

func (l openList) json() string {
	b, _ := json.Marshal(l) // Numbers and texts give no error.
	return string(b)
}

// portText makes "22/tcp, 80/tcp" from the positions in the list, with the lowest port first.
func (l openList) portText(services string) string {
	var ports []string
	for _, k := range strings.Split(services, ",") {
		if i, err := strconv.Atoi(k); err == nil && i >= 0 && i < len(l) {
			ports = append(ports, l[i].ports...)
		}
	}
	return portText(ports)
}

// openServices returns the services that other computers can open, for the query above. known has the hosts of which the
// services are known now. If the check does not work anymore, the last list still counts, because an issue must not go away.
func (a *App) openServices() (list openList, known map[int64]bool, err error) {
	hs, err := rows(a.db, "SELECT 0 id UNION ALL SELECT id FROM hosts WHERE state='active'")
	if err != nil {
		return nil, nil, err
	}
	list = openList{}
	known = map[int64]bool{}
	for _, h := range hs {
		id := h["id"].(int64)
		u, at := a.readUpdates(id), map[string]int{}
		known[id] = u.Services != nil && u.ServicesAt == 0
		for _, s := range u.Services {
			if !s.Open || s.Package == "" {
				continue
			}
			i, ok := at[s.Package]
			if !ok {
				i, at[s.Package] = len(list), len(list)
				list = append(list, openService{Host: id, Package: s.Package})
			}
			list[i].ports = append(list[i].ports, fmt.Sprintf("%d/%s", s.Port, s.Proto))
		}
	}
	return list, known, nil
}

// sshPorts has the open ports of the SSH server for each host.
func (a *App) sshPorts() (map[int64]string, error) {
	list, _, err := a.openServices()
	if err != nil {
		return nil, err
	}
	out := map[int64]string{}
	for _, s := range list {
		if s.Package == "openssh-server" {
			out[s.Host] = portText(s.ports)
		}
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
	// CROSS JOIN: SQLite must read the findings of each host with an open service one time, and not again for each service.
	rs, err := rows(a.db, openPackages+`SELECT t.id,t.name,t.host_id,o.pkg,o.services,f.rule,`+urgent+` urgent,f.sev=4
		AND f.fixed<>'' critical,f.fixed<>'' fixed,`+urgentAt+` urgent_at,
		f.first_seen
		FROM (SELECT DISTINCT target_id FROM o) x CROSS JOIN targets t ON t.id=x.target_id
			CROSS JOIN findings f INDEXED BY findings_target ON f.target_id=x.target_id
			CROSS JOIN o ON o.target_id=f.target_id AND o.pkg=f.pkg AND o.eco=f.eco CROSS JOIN rules r ON r.id=f.rule
		WHERE f.class='vuln' AND (`+urgent+` OR f.sev=4 AND f.fixed<>'') AND `+remote+open+scope+` ORDER BY t.id,o.pkg,f.rule`, list.json())
	if err != nil {
		return nil, err
	}
	var out []*exposedService
	for _, r := range rs {
		id, pkg, rule := r["id"].(int64), r["pkg"].(string), r["rule"].(string)
		if n := len(out); n == 0 || out[n-1].target != id || out[n-1].pkg != pkg {
			out = append(out, &exposedService{target: id, name: r["name"].(string), host: r["host_id"].(int64), pkg: pkg, ports: list.portText(r["services"].(string))})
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

func portText(ports []string) string {
	l := slices.Clone(ports)
	slices.SortFunc(l, naturalCompare)
	l = slices.Compact(l)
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
	rs, err := rows(a.db, openPackages+"SELECT target_id,eco,pkg,services FROM o", list.json())
	if err != nil {
		return err
	}
	services := map[string]string{}
	key := func(target, eco, pkg any) string { return fmt.Sprint(target, "\x00", eco, "\x00", pkg) }
	for _, r := range rs {
		services[key(r["target_id"], r["eco"], r["pkg"])] = r["services"].(string)
	}
	for _, f := range findings {
		if f["kind"] == "host" {
			f["ports"], f["services_known"] = list.portText(services[key(f["target_id"], f["eco"], f["pkg"])]), known[f["host_id"].(int64)]
		}
	}
	return nil
}
