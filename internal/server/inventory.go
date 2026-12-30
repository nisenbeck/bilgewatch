package server

import (
	"database/sql"
	"encoding/json"

	"bilgewatch/internal/docker"
)

// saveInventory writes the images and containers of one host. Without an inventory, the host has no Docker.
func saveInventory(tx *sql.Tx, host int64, inv *docker.Inventory, ts int64) error {
	if _, err := tx.Exec(`UPDATE targets SET last_seen=CASE WHEN present=1 THEN ? ELSE last_seen END,present=0,running=0,in_use=0,
		exposed=0,containers='[]' WHERE kind IN('image','container') AND host_id=?`, ts, host); err != nil || inv == nil {
		return err
	}
	for _, im := range inv.Images {
		running := 0
		for _, c := range im.Containers {
			if c.State == "running" {
				running++
			}
		}
		cs, _ := json.Marshal(append([]docker.ContainerRef{}, im.Containers...))
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,size,created,containers,running,in_use,first_seen,last_seen)
			VALUES(?,'image',?,?,?,?,?,?,?,?,?) ON CONFLICT(host_id,kind,name) DO UPDATE
				SET update_checked=CASE WHEN image_id=excluded.image_id THEN update_checked ELSE 0 END,
			image_id=excluded.image_id,size=excluded.size,
			created=excluded.created,containers=excluded.containers,running=excluded.running,in_use=excluded.in_use,
				last_seen=excluded.last_seen,present=1`,
			host, im.Name, im.ImageID, im.Size, im.Created, string(cs), running, len(im.Containers) > 0, ts, ts); err != nil {
			return err
		}
	}
	for _, c := range inv.Containers {
		if _, err := tx.Exec(`INSERT INTO targets(host_id,kind,name,image_id,image_name,running,in_use,project,service,workdir,
			wanted_image,first_seen,last_seen) VALUES(?,'container',?,?,?,?,1,?,?,?,?,?,?)
			ON CONFLICT(host_id,kind,name) DO UPDATE
				SET image_id=excluded.image_id,image_name=excluded.image_name,running=excluded.running,in_use=1,
			project=excluded.project,service=excluded.service,workdir=excluded.workdir,wanted_image=excluded.wanted_image,
				last_seen=excluded.last_seen,present=1`,
			host, c.Name, c.Hash, c.ImageName, c.Running, c.Project, c.Service, c.Workdir, c.Wanted, ts, ts); err != nil {
			return err
		}
		// "Internal" was a decision about a container without a public port. If it gets one, the user must decide again.
		if _, err := tx.Exec(`INSERT INTO reach(target_id,port) SELECT id,?3 FROM targets
			WHERE host_id=?1 AND kind='container' AND name=?2 ON CONFLICT DO UPDATE SET
			choice=CASE WHEN choice='internal' AND port<>?4 AND ?3=?4 THEN '' ELSE choice END,port=?3`, host, c.Name, reachOf(inv, c), portNetwork); err != nil {
			return err
		}
	}
	return applyReach(tx, host)
}
