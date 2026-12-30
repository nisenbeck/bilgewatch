package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Groups are a tree, for example customer, location and provider. A host is in a maximum of one group. Tags are a flat
// list, and a host can have many. Both only sort and filter: they do not limit who can see a host.

const (
	maxGroups   = 2000
	maxHostTags = 30
	maxLabel    = 60 // Characters in the name of a group or a tag
)

// inGroup selects the group %d and all groups below it.
const inGroup = "(WITH RECURSIVE g(id) AS (SELECT %d UNION SELECT c.id FROM host_groups c JOIN g ON c.parent_id=g.id) SELECT id FROM g)"

// hostSQL limits a query to the hosts of the filter. host is one host or, with a "g" before the number, a group with all
// groups below it. 0 is the server on which Bilgewatch runs, and without a value there is no limit. tag is a list of
// tags, and a host must have all of them. A value that is not valid gives nothing: with all hosts, the page would show
// other customers than its filter tells. The text contains only numbers from the request.
func hostSQL(q url.Values) string {
	s := ""
	host, group := strings.CutPrefix(q.Get("host"), "g")
	if n, err := strconv.ParseUint(host, 10, 32); err == nil && group {
		s = " AND t.host_id IN(SELECT host_id FROM group_hosts WHERE group_id IN" + fmt.Sprintf(inGroup, n) + ")"
	} else if err == nil {
		s = fmt.Sprintf(" AND t.host_id=%d", n)
	} else if q.Get("host") != "" {
		return " AND 0"
	}
	if q.Get("tag") == "" {
		return s
	}
	for i, x := range strings.Split(q.Get("tag"), ",") {
		n, err := strconv.ParseUint(x, 10, 32)
		if err != nil || i >= maxHostTags {
			return " AND 0"
		}
		s += fmt.Sprintf(" AND t.host_id IN(SELECT host_id FROM host_tags WHERE tag_id=%d)", n)
	}
	return s
}

// shownHosts gives the IDs of the hosts in the filter, for a query.
func shownHosts(q url.Values) string {
	return "(SELECT t.host_id FROM (SELECT 0 host_id UNION ALL SELECT id FROM hosts WHERE state='active') t WHERE 1=1" + hostSQL(q) + ")"
}

// label examines the name of a group or a tag. A comma separates the tags in the form.
func label(s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" || utf8.RuneCountInString(s) > maxLabel || !utf8.ValidString(s) || strings.Contains(s, ",") || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", bad("A name must have 1 to %d characters and no comma.", maxLabel)
	}
	return s, nil
}

// labels adds the groups and the tags to the status, because the filter in the menu needs them.
func (a *App) labels(out map[string]any) (err error) {
	const of = `COALESCE((SELECT group_id FROM group_hosts WHERE host_id=h.id),0) group_id,
		COALESCE((SELECT GROUP_CONCAT(tag_id) FROM host_tags WHERE host_id=h.id),'') tags`
	if out["hosts"], err = rows(a.db, "SELECT h.id,h.name,"+of+" FROM hosts h WHERE h.accepted_at>0 ORDER BY h.name"); err != nil {
		return err
	}
	if out["local"], err = row(a.db, "SELECT h.id,"+of+" FROM (SELECT 0 id) h"); err != nil {
		return err
	}
	if out["groups"], err = rows(a.db, "SELECT id,parent_id,name,exposure,weight FROM host_groups ORDER BY name COLLATE NOCASE"); err != nil {
		return err
	}
	out["tags"], err = rows(a.db, "SELECT id,name FROM tags ORDER BY name COLLATE NOCASE")
	return err
}

type groupForm struct {
	Name   string `json:"name"`
	Parent int64  `json:"parent"`
	hostRating
}

// readGroup examines the form. The caller holds the transaction, so the tree does not change after the check.
func readGroup(tx *sql.Tx, in *groupForm, id int64) (err error) {
	if in.Name, err = label(in.Name); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	var x int
	if in.Parent != 0 {
		if err := tx.QueryRow("SELECT 1 FROM host_groups WHERE id=?", in.Parent).Scan(&x); errors.Is(err, sql.ErrNoRows) {
			return bad("The group above does not exist now.")
		} else if err != nil {
			return err
		}
	}
	if id != 0 {
		if err := tx.QueryRow("SELECT ? IN"+fmt.Sprintf(inGroup, id), in.Parent).Scan(&x); err != nil {
			return err
		}
		if x != 0 {
			return bad("A group cannot be below itself.")
		}
	}
	return freeName(tx, in.Name, in.Parent, id)
}

func freeName(tx *sql.Tx, name string, parent, id int64) error {
	var x int
	err := tx.QueryRow("SELECT 1 FROM host_groups WHERE parent_id=? AND name=? COLLATE NOCASE AND id<>?", parent, name, id).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil {
		return bad("There is already a group %q in this place.", name)
	}
	return err
}

func (a *App) postGroup(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in groupForm
	if err := body(r, &in); err != nil {
		return nil, err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := readGroup(tx, &in, 0); err != nil {
		return nil, err
	}
	var n, id int64
	if err := tx.QueryRow("SELECT COUNT(*) FROM host_groups").Scan(&n); err != nil {
		return nil, err
	}
	if n >= maxGroups {
		return nil, bad("There are too many groups.")
	}
	if err := tx.QueryRow("INSERT INTO host_groups(name,parent_id,exposure,weight) VALUES(?,?,?,?) RETURNING id", in.Name, in.Parent, in.Exposure, in.Weight).Scan(&id); err != nil {
		return nil, err
	}
	path, err := groupPath(tx, id)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	note(r, "%s, %s", path, in.hostRating)
	return map[string]any{"id": id}, nil
}

func (a *App) patchGroup(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in groupForm
	if err := body(r, &in); err != nil {
		return nil, err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	before, err := groupPath(tx, id)
	if err != nil {
		return nil, err
	}
	if err := readGroup(tx, &in, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec("UPDATE host_groups SET name=?,parent_id=?,exposure=?,weight=? WHERE id=?", in.Name, in.Parent, in.Exposure, in.Weight, id); err != nil {
		return nil, err
	}
	after, err := groupPath(tx, id)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	note(r, "%s, now %s, %s", before, after, in.hostRating)
	return okay, nil
}

// deleteGroup moves the hosts and the groups in it one level up. It never deletes a host.
func (a *App) deleteGroup(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	path, err := groupPath(tx, id)
	if err != nil {
		return nil, err
	}
	var parent int64
	if err := tx.QueryRow("SELECT parent_id FROM host_groups WHERE id=?", id).Scan(&parent); err != nil {
		return nil, err
	}
	below, err := rows(tx, "SELECT id,name FROM host_groups WHERE parent_id=?", id)
	if err != nil {
		return nil, err
	}
	for _, g := range below {
		// The group itself does not count, because it goes away.
		if err := freeName(tx, g["name"].(string), parent, id); err != nil {
			return nil, err
		}
	}
	hosts := "UPDATE group_hosts SET group_id=?2 WHERE group_id=?1"
	if parent == 0 {
		hosts = "DELETE FROM group_hosts WHERE group_id=?1 AND ?2=0"
	}
	// The group goes away before its groups move up, because one of them can have the same name.
	for _, q := range []string{hosts, "DELETE FROM host_groups WHERE id=?1 AND ?2=?2", "UPDATE host_groups SET parent_id=?2 WHERE parent_id=?1"} {
		if _, err := tx.Exec(q, id, parent); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	note(r, "%s", path)
	return okay, nil
}

// groupPath returns for example "Customer A / Cloud". An unknown group is an error, and 0 is an empty text.
func groupPath(tx *sql.Tx, id int64) (string, error) {
	path := []string{}
	for id != 0 && len(path) <= maxGroups {
		var name string
		if err := tx.QueryRow("SELECT name,parent_id FROM host_groups WHERE id=?", id).Scan(&name, &id); err != nil {
			return "", err
		}
		path = append([]string{name}, path...)
	}
	return strings.Join(path, " / "), nil
}

// putLabels sets the group and all tags of one host. A new tag starts with its first host and goes away with its last one.
func (a *App) putLabels(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Group int64    `json:"group"`
		Tags  []string `json:"tags"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if len(in.Tags) > maxHostTags {
		return nil, bad("A host can have a maximum of %d tags.", maxHostTags)
	}
	for i := range in.Tags {
		if in.Tags[i], err = label(in.Tags[i]); err != nil {
			return nil, err
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	name := a.cfg.HostLabel
	if id != 0 {
		if err := tx.QueryRow("SELECT name FROM hosts WHERE id=? AND state='active'", id).Scan(&name); err != nil {
			return nil, err
		}
	}
	path, err := groupPath(tx, in.Group)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, bad("The group does not exist now.")
	}
	if err != nil {
		return nil, err
	}
	if err := dropLabels(tx, id); err != nil {
		return nil, err
	}
	if in.Group != 0 {
		if _, err := tx.Exec("INSERT INTO group_hosts VALUES(?,?)", id, in.Group); err != nil {
			return nil, err
		}
	}
	for _, t := range in.Tags {
		if _, err := tx.Exec("INSERT INTO tags(name) VALUES(?) ON CONFLICT DO NOTHING", t); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("INSERT OR IGNORE INTO host_tags SELECT ?,id FROM tags WHERE name=?", id, t); err != nil {
			return nil, err
		}
	}
	if err := dropOldTags(tx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if path == "" {
		path = "none"
	}
	tags := "none"
	if len(in.Tags) > 0 {
		slices.Sort(in.Tags)
		tags = strings.Join(slices.Compact(in.Tags), ", ")
	}
	note(r, "%s: group: %s, tags: %s", name, path, tags)
	return okay, nil
}

func dropLabels(x execer, host int64) error {
	_, err := x.Exec("DELETE FROM group_hosts WHERE host_id=?", host)
	_, terr := x.Exec("DELETE FROM host_tags WHERE host_id=?", host)
	return errors.Join(err, terr)
}

func dropOldTags(x execer) error {
	_, err := x.Exec("DELETE FROM tags WHERE id NOT IN(SELECT tag_id FROM host_tags)")
	return err
}
