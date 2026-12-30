package server

import (
	"database/sql"
	"slices"
	"strings"

	"bilgewatch/internal/docker"
)

// How other computers can get to a container. Docker knows only the published ports. A reverse proxy can publish a
// container that has only a local port or no port, and no program can find this out for each proxy. So the user decides.
const (
	portNone = iota
	portLocal
	portNetwork
)

const reachTable = ";CREATE TABLE IF NOT EXISTS reach(target_id INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE, port INTEGER NOT NULL DEFAULT 0, choice TEXT NOT NULL DEFAULT '')"

var reachChoices = []string{"", "public", "internal"}

func publishedPort(c docker.ContainerInfo) int {
	if c.Exposed {
		return portNetwork
	}
	for _, bs := range c.Inspect.HostConfig.PortBindings {
		if len(bs) > 0 {
			return portLocal
		}
	}
	return portNone
}

// port also finds the port of a container that uses the network of a different container, for example of a VPN.
func reachOf(inv *docker.Inventory, c docker.ContainerInfo) int {
	if id, ok := strings.CutPrefix(c.Inspect.HostConfig.NetworkMode, "container:"); ok {
		i := slices.IndexFunc(inv.Containers, func(x docker.ContainerInfo) bool { return x.Inspect.ID == id || x.Name == id })
		if i < 0 {
			return portNone
		}
		c = inv.Containers[i]
	}
	return publishedPort(c)
}

// applyReach calculates which containers and images of a host are open to the network.
func applyReach(tx *sql.Tx, host int64) error {
	if _, err := tx.Exec(`UPDATE targets SET exposed=COALESCE((SELECT targets.running>0
		AND (r.choice='public' OR r.port=? AND r.choice<>'internal') FROM reach r WHERE r.target_id=targets.id),0)
		WHERE kind='container' AND present=1 AND host_id=?`, portNetwork, host); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE targets SET exposed=EXISTS(SELECT 1 FROM json_each(targets.containers) j
		JOIN targets c ON c.host_id=targets.host_id AND c.kind='container' AND c.name=json_extract(j.value,'$.name')
		WHERE c.present=1 AND c.exposed=1)
		WHERE kind='image' AND present=1 AND host_id=?`, host)
	return err
}

func (a *App) setReach(id int64, choice string) error {
	if !slices.Contains(reachChoices, choice) {
		return bad("invalid value")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kind string
	var host int64
	if err := tx.QueryRow("SELECT kind,host_id FROM targets WHERE id=?", id).Scan(&kind, &host); err != nil {
		return err
	}
	if kind != "container" {
		return bad("only a container can have this value")
	}
	if _, err := tx.Exec("INSERT INTO reach(target_id,choice) VALUES(?1,?2) ON CONFLICT DO UPDATE SET choice=?2", id, choice); err != nil {
		return err
	}
	if err := applyReach(tx, host); err != nil {
		return err
	}
	return tx.Commit()
}

// containersOf returns the containers of the targets that agree with a condition. The one that is the easiest to get to is first.
func (a *App) containersOf(where string, args ...any) ([]map[string]any, error) {
	return rows(a.db, `WITH m AS MATERIALIZED (SELECT t.id,t.kind,t.host_id,t.containers FROM targets t WHERE t.present=1 AND `+where+`),
		p(target_id,id) AS (SELECT id,id FROM m WHERE kind='container' UNION SELECT m.id,c.id FROM m CROSS
			JOIN json_each(m.containers) j CROSS
			JOIN targets c ON c.host_id=m.host_id AND c.kind='container' AND c.name=json_extract(j.value,'$.name')
			WHERE m.kind='image')
		SELECT p.target_id,c.id,c.name,c.running,c.exposed,COALESCE(r.port,0) port,COALESCE(r.choice,'') choice FROM p
			JOIN targets c ON c.id=p.id
		LEFT JOIN reach r ON r.target_id=c.id WHERE c.present=1
			ORDER BY c.exposed DESC,c.running DESC,choice='internal',port DESC,c.name LIMIT 1000`, args...)
}
