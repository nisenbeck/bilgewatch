package server

import (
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

type hostRating struct{ exposure, weight string }

func (a *App) ratings() (map[int64]hostRating, error) {
	rs, err := a.db.Query("SELECT host_id,exposure,weight FROM host_ratings")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int64]hostRating{}
	for rs.Next() {
		var id int64
		var r hostRating
		if err := rs.Scan(&id, &r.exposure, &r.weight); err != nil {
			return nil, err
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
	case r.exposure == "internet" && slices.Contains([]string{"host", "service", "login", "port"}, kind):
		change, why = change+1, append(why, "other computers can get to the host from the internet")
	case r.exposure == "internal":
		change, why = change-1, append(why, "the host is only in your own network")
	}
	switch r.weight {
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
	var in struct {
		Exposure string `json:"exposure"`
		Weight   string `json:"weight"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"", "internet", "internal"}, in.Exposure) || !slices.Contains([]string{"", "high", "low"}, in.Weight) {
		return nil, bad("invalid value")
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
	text := func(s, none string) string {
		if s == "" {
			return none
		}
		return s
	}
	note(r, "%s: access: %s, importance: %s", name, text(in.Exposure, "not decided"), text(in.Weight, "normal"))
	return okay, nil
}
