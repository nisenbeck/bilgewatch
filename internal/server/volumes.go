package server

import (
	"encoding/json"
	"os"
)

// volumeList returns the unused volumes of the hosts in the view.
func (a *App) volumeList(where string) (any, error) {
	hs, err := rows(a.db, `SELECT t.host_id FROM (SELECT id host_id,name FROM hosts WHERE state='active' UNION ALL SELECT 0,'') t
		WHERE 1=1`+where+" ORDER BY t.host_id>0,t.name")
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, h := range hs {
		id := h["host_id"].(int64)
		if v := a.readUpdates(id).Volumes; v != nil && v.Anonymous+len(v.Named) > 0 {
			out = append(out, map[string]any{"host_id": id, "volumes": v})
		}
	}
	return out, nil
}

// readUpdates returns nothing if the file is bad: this must not stop the page for the other hosts.
func (a *App) readUpdates(id int64) (u hostUpdates) {
	b, err := os.ReadFile(a.updatesFile(id))
	if err != nil {
		return u
	}
	if json.Unmarshal(b, &u) != nil || !a.ownFile(id, u.Token) {
		return hostUpdates{}
	}
	return u
}
