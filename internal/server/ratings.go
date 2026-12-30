package server

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// ratingTables: the attack vector of a CVE, and the opinion of the user about a host. The host 0 has no line in hosts.
const ratingTables = ";CREATE TABLE IF NOT EXISTS vectors(rule TEXT PRIMARY KEY, vector TEXT NOT NULL) WITHOUT ROWID" +
	";CREATE TABLE IF NOT EXISTS host_ratings(host_id INTEGER PRIMARY KEY, exposure TEXT NOT NULL, weight TEXT NOT NULL)"

// remote is false for a CVE that an attacker can use only from a program on the system (L), or with the device in the hand (P).
// Without data, the attack is possible from other computers.
const remote = "(NOT EXISTS(SELECT 1 FROM vectors av WHERE av.rule=f.rule AND av.vector IN('L','P')))"

// vectorOf returns the letter of the attack vector from a CVSS text, for example "CVSS:3.1/AV:N/AC:L".
func vectorOf(cvss string) string {
	for _, p := range strings.Split(cvss, "/") {
		if v, ok := strings.CutPrefix(p, "AV:"); ok && len(v) == 1 && strings.Contains("NALP", v) {
			return v
		}
	}
	return ""
}

// widest returns the vector with the largest reach, because the sources do not always agree.
func widest(vs ...string) string {
	for _, v := range []string{"N", "A", "L", "P"} {
		if slices.Contains(vs, v) {
			return v
		}
	}
	return ""
}

// hostRating has an empty value if nobody decided. The host then uses the value of its group, and a group uses the value
// of the group above. The value "none" stops this: the host or the group has no special access or importance.
type hostRating struct {
	Exposure string `json:"exposure"`
	Weight   string `json:"weight"`
}

func (r hostRating) check() error {
	if !slices.Contains([]string{"", "none", "internet", "internal"}, r.Exposure) || !slices.Contains([]string{"", "none", "high", "low"}, r.Weight) {
		return bad("invalid value")
	}
	return nil
}

// String is for the audit log.
func (r hostRating) String() string {
	text := func(s, none string) string {
		switch s {
		case "":
			return "not set"
		case "none":
			return none
		}
		return s
	}
	return fmt.Sprintf("access: %s, importance: %s", text(r.Exposure, "not decided"), text(r.Weight, "normal"))
}

// ratings returns the rating of each host together with the values from its groups.
func (a *App) ratings() (map[int64]hostRating, error) {
	type group struct {
		parent int64
		hostRating
	}
	groups := map[int64]group{}
	gs, err := a.db.Query("SELECT id,parent_id,exposure,weight FROM host_groups")
	if err != nil {
		return nil, err
	}
	defer gs.Close()
	for gs.Next() {
		var id int64
		var g group
		if err := gs.Scan(&id, &g.parent, &g.Exposure, &g.Weight); err != nil {
			return nil, err
		}
		groups[id] = g
	}
	if err := gs.Err(); err != nil {
		return nil, err
	}
	rs, err := a.db.Query(`SELECT h.id,COALESCE(r.exposure,''),COALESCE(r.weight,''),COALESCE(g.group_id,0)
		FROM (SELECT host_id id FROM host_ratings UNION SELECT host_id FROM group_hosts) h
		LEFT JOIN host_ratings r ON r.host_id=h.id LEFT JOIN group_hosts g ON g.host_id=h.id`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int64]hostRating{}
	for rs.Next() {
		var id, in int64
		var r hostRating
		if err := rs.Scan(&id, &r.Exposure, &r.Weight, &in); err != nil {
			return nil, err
		}
		for n := 0; in != 0 && n < maxGroups; n++ {
			g := groups[in]
			r.Exposure, r.Weight, in = cmp.Or(r.Exposure, g.Exposure), cmp.Or(r.Weight, g.Weight), g.parent
		}
		out[id] = r
	}
	return out, rs.Err()
}

// rate changes the severity of an issue by a maximum of one level for each reason. A sign of an attack is always critical.
func (r hostRating) rate(kind string, sev int) (int, string) {
	if kind == "attack" {
		return sev, ""
	}
	change, why := 0, []string{}
	switch {
	case r.Exposure == "internet" && slices.Contains([]string{"host", "service", "login", "port"}, kind):
		change, why = change+1, append(why, "other computers can get to the host from the internet")
	case r.Exposure == "internal":
		change, why = change-1, append(why, "the host is only in your own network")
	}
	switch r.Weight {
	case "high":
		change, why = change+1, append(why, "the host is important")
	case "low":
		change, why = change-1, append(why, "the host is not important")
	}
	if len(why) == 0 {
		return sev, ""
	}
	return min(sevCritical, max(sevLow, sev+change)), "Your rating is part of the severity: " + strings.Join(why, ", and ") + "."
}

func (a *App) putRating(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in hostRating
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if err := in.check(); err != nil {
		return nil, err
	}
	name := a.cfg.HostLabel
	if id != 0 {
		if err := a.db.QueryRow("SELECT name FROM hosts WHERE id=? AND state='active'", id).Scan(&name); err != nil {
			return nil, err
		}
	}
	if _, err := a.db.Exec("INSERT INTO host_ratings VALUES(?1,?2,?3) ON CONFLICT DO UPDATE SET exposure=?2,weight=?3", id, in.Exposure, in.Weight); err != nil {
		return nil, err
	}
	note(r, "%s: %s", name, in)
	return okay, nil
}
