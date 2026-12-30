package server

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterCollationUtf8("NATCMP", naturalCompare)
}

// naturalCompare ignores case and compares digit groups as numbers, so 1.9 is before 1.10.
func naturalCompare(a, b string) int {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	number := func(s string) (num, rest string) {
		i := 0
		for i < len(s) && digit(s[i]) {
			i++
		}
		return strings.TrimLeft(s[:i], "0"), s[i:]
	}
	x, y := strings.ToLower(a), strings.ToLower(b)
	for x != "" && y != "" {
		if digit(x[0]) && digit(y[0]) {
			var n, m string
			n, x = number(x)
			m, y = number(y)
			if c := cmp.Or(cmp.Compare(len(n), len(m)), strings.Compare(n, m)); c != 0 {
				return c
			}
			continue
		}
		if x[0] != y[0] {
			return cmp.Compare(x[0], y[0])
		}
		x, y = x[1:], y[1:]
	}
	// Different texts must never be equal, or the order is not stable.
	return cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(a, b))
}

// The schema of version 1.0.0 stays as it is, because users have databases with it. Each later change is a new step
// at the end of dbSteps. A new database gets the same steps, so all databases are equal.
const firstSchema = 10

var dbSteps = []string{
	// An exception without a rule is for all vulnerabilities of a package. A batch is the exceptions of one form,
	// each for exactly one finding. If urgent is 0, the exception does not apply while the finding is urgent.
	`ALTER TABLE ignores ADD COLUMN version TEXT NOT NULL DEFAULT '';
	ALTER TABLE ignores ADD COLUMN eco TEXT NOT NULL DEFAULT '';
	ALTER TABLE ignores ADD COLUMN batch INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE ignores ADD COLUMN location TEXT NOT NULL DEFAULT '';
	ALTER TABLE ignores ADD COLUMN urgent INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE target_products ADD COLUMN eco TEXT NOT NULL DEFAULT '';
	CREATE INDEX ignores_rule ON ignores(rule,pkg);`,
	// Groups and tags of the hosts. The host 0 has no line in hosts, so there is no foreign key for it. The numbers of
	// deleted groups and tags do not come back, because a browser can still have them in its filter.
	`CREATE TABLE host_groups(id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL);
	CREATE UNIQUE INDEX host_groups_name ON host_groups(parent_id,name COLLATE NOCASE);
	CREATE TABLE group_hosts(host_id INTEGER PRIMARY KEY, group_id INTEGER NOT NULL REFERENCES host_groups(id));
	CREATE INDEX group_hosts_group ON group_hosts(group_id);
	CREATE TABLE tags(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE);
	CREATE TABLE host_tags(host_id INTEGER NOT NULL, tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE, PRIMARY KEY(host_id,tag_id)) WITHOUT ROWID;
	CREATE INDEX host_tags_tag ON host_tags(tag_id);`,
	// Most findings are vulnerabilities. The issues need all others.
	"CREATE INDEX findings_other ON findings(target_id) WHERE class<>'vuln'",
	// The rating of a group, with the same values as in host_ratings
	`ALTER TABLE host_groups ADD COLUMN exposure TEXT NOT NULL DEFAULT '';
	ALTER TABLE host_groups ADD COLUMN weight TEXT NOT NULL DEFAULT '';`,
}

const schema = `
-- host_id 0 is the server on which Bilgewatch runs. An ID must never come back for a different host or target.
-- image_id is also a hash of the settings, packages or files of the other kinds. sbom_id is the image of which the
-- list is here, and tried_image_id is the one of the last scan, also if it failed.
CREATE TABLE targets(
  id INTEGER PRIMARY KEY AUTOINCREMENT, host_id INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, name TEXT NOT NULL,
  image_id TEXT NOT NULL DEFAULT '', sbom_id TEXT NOT NULL DEFAULT '', tried_image_id TEXT NOT NULL DEFAULT '', scanned_image_id TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0,
  containers TEXT NOT NULL DEFAULT '[]', running INTEGER NOT NULL DEFAULT 0, in_use INTEGER NOT NULL DEFAULT 0, exposed INTEGER NOT NULL DEFAULT 0,
  image_name TEXT NOT NULL DEFAULT '', project TEXT NOT NULL DEFAULT '', service TEXT NOT NULL DEFAULT '', workdir TEXT NOT NULL DEFAULT '', wanted_image TEXT NOT NULL DEFAULT '',
  present INTEGER NOT NULL DEFAULT 1, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, excluded_reason TEXT NOT NULL DEFAULT '', excluded_by TEXT NOT NULL DEFAULT '',
  excluded_at INTEGER NOT NULL DEFAULT 0, excluded_until INTEGER NOT NULL DEFAULT 0,
  last_scan_at INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', warning TEXT NOT NULL DEFAULT '', sources TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '', eol INTEGER NOT NULL DEFAULT 0, diff_ids TEXT NOT NULL DEFAULT '',
  pkg_count INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL DEFAULT '', update_state TEXT NOT NULL DEFAULT '', update_checked INTEGER NOT NULL DEFAULT 0, upgrade_checked INTEGER NOT NULL DEFAULT 0,
  UNIQUE(host_id,kind,name));
CREATE TABLE hosts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, hostname TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', token TEXT NOT NULL UNIQUE,
  ip TEXT NOT NULL, pin_ip INTEGER NOT NULL DEFAULT 1, last_ip TEXT NOT NULL DEFAULT '', refused_ip TEXT NOT NULL DEFAULT '', refused_at INTEGER NOT NULL DEFAULT 0,
  os TEXT NOT NULL DEFAULT '', kernel TEXT NOT NULL DEFAULT '', code_by TEXT NOT NULL, enrolled_at INTEGER NOT NULL,
  accepted_by TEXT NOT NULL DEFAULT '', accepted_at INTEGER NOT NULL DEFAULT 0, last_report INTEGER NOT NULL DEFAULT 0, scanned_at INTEGER NOT NULL DEFAULT 0,
  version TEXT NOT NULL DEFAULT '', docker INTEGER NOT NULL DEFAULT 0, docker_error TEXT NOT NULL DEFAULT '', dangling INTEGER NOT NULL DEFAULT 0, dangling_size INTEGER NOT NULL DEFAULT 0);
CREATE TABLE host_codes(hash TEXT PRIMARY KEY, until INTEGER NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE scans(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  status TEXT NOT NULL, trigger TEXT NOT NULL, requested_by TEXT NOT NULL DEFAULT '',
  queued_at INTEGER NOT NULL, started_at INTEGER NOT NULL DEFAULT 0, finished_at INTEGER NOT NULL DEFAULT 0,
  critical INTEGER NOT NULL DEFAULT 0, high INTEGER NOT NULL DEFAULT 0, medium INTEGER NOT NULL DEFAULT 0, low INTEGER NOT NULL DEFAULT 0,
  new INTEGER NOT NULL DEFAULT 0, resolved INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '',
  restarts INTEGER NOT NULL DEFAULT 0);
CREATE INDEX scans_target ON scans(target_id,id);
CREATE INDEX scans_status ON scans(status);
CREATE TABLE findings(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  fp TEXT NOT NULL, class TEXT NOT NULL, rule TEXT NOT NULL, pkg TEXT NOT NULL DEFAULT '', eco TEXT NOT NULL DEFAULT '',
  installed TEXT NOT NULL DEFAULT '', fixed TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
  sev INTEGER NOT NULL, location TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', layer TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, resolved_at INTEGER NOT NULL DEFAULT 0,
  baseline INTEGER NOT NULL DEFAULT 0, ignore_id INTEGER NOT NULL DEFAULT 0,
  UNIQUE(target_id,fp));
CREATE INDEX findings_rule ON findings(rule);
CREATE INDEX findings_open ON findings(resolved_at,ignore_id,sev);
CREATE INDEX findings_pkg ON findings(pkg);
-- Without this index, SQLite reads all open findings to get the findings of one target.
CREATE INDEX findings_target ON findings(target_id,resolved_at,ignore_id);
CREATE TABLE rules(
  id TEXT PRIMARY KEY, class TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  resolution TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', refs TEXT NOT NULL DEFAULT '[]', cwe TEXT NOT NULL DEFAULT '',
  cvss REAL NOT NULL DEFAULT 0, published TEXT NOT NULL DEFAULT '',
  kev INTEGER NOT NULL DEFAULT 0, epss REAL NOT NULL DEFAULT 0);
CREATE TABLE kev(cve TEXT PRIMARY KEY, added TEXT, ransomware INTEGER, action TEXT);
CREATE TABLE epss(cve TEXT PRIMARY KEY, score REAL) WITHOUT ROWID;
CREATE TABLE packages(
  target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  name TEXT NOT NULL, version TEXT NOT NULL, eco TEXT NOT NULL, location TEXT NOT NULL, licenses TEXT NOT NULL, layer TEXT NOT NULL, src TEXT NOT NULL);
CREATE INDEX packages_target ON packages(target_id);
CREATE INDEX packages_name ON packages(name);
CREATE TABLE layers(
  target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  idx INTEGER NOT NULL, diff_id TEXT NOT NULL, size INTEGER NOT NULL, command TEXT NOT NULL, created TEXT NOT NULL);
CREATE INDEX layers_target ON layers(target_id);
CREATE TABLE lifecycles(product TEXT NOT NULL, cycle TEXT NOT NULL, eol TEXT NOT NULL, latest TEXT NOT NULL, PRIMARY KEY(product,cycle));
CREATE TABLE target_products(
  target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  name TEXT NOT NULL, version TEXT NOT NULL, product TEXT NOT NULL, cycle TEXT NOT NULL, PRIMARY KEY(target_id,product,version,name));
CREATE TABLE upgrades(target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE, name TEXT NOT NULL, pos INTEGER NOT NULL, PRIMARY KEY(target_id,name));
CREATE TABLE ignores(
  id INTEGER PRIMARY KEY, rule TEXT NOT NULL, pkg TEXT NOT NULL DEFAULT '', target_id INTEGER REFERENCES targets(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE snapshots(
  day TEXT NOT NULL, scope TEXT NOT NULL, critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, fixable INTEGER,
  PRIMARY KEY(day,scope));
CREATE TABLE audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX audit_at ON audit(at);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

// These tables are also a part of the schema of version 1.0.0.
const notices = "CREATE TABLE IF NOT EXISTS malware(eco TEXT NOT NULL, name TEXT NOT NULL, id TEXT NOT NULL, versions TEXT NOT NULL, PRIMARY KEY(eco,name,id)) WITHOUT ROWID;" +
	"CREATE INDEX IF NOT EXISTS malware_id ON malware(id);" +
	"CREATE TABLE IF NOT EXISTS image_notices(target_id INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE, checked INTEGER NOT NULL, text TEXT NOT NULL)" + reachTable + ratingTables + urgentTable

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-32000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(6)
	if err := prepareDB(db, path, firstSchema, schema+notices, dbSteps); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// copyOf is the name of the copy that prepareDB makes before it changes a database.
func copyOf(path string, version int) string { return fmt.Sprintf("%s.schema-%d", path, version) }

// prepareDB makes the tables of a new database, or does the steps that an older database does not have yet.
// If something fails, the database stays as it was.
func prepareDB(db *sql.DB, path string, first int, schema string, steps []string) error {
	ctx, newest := context.Background(), first+len(steps)
	version, err := dbVersion(db, first)
	if version > newest {
		way := "There is no copy for this version"
		for v := newest; v >= first; v-- {
			if _, err := os.Stat(copyOf(path, v)); err == nil {
				way = "To go back with the copy " + filepath.Base(copyOf(path, v)) + ", see docs/installation.md"
				break
			}
		}
		return fmt.Errorf("a newer Bilgewatch used %s (schema %d, but this version knows only %d). Nothing changed. Use the newer version again. %s", filepath.Base(path), version, newest, way)
	}
	if err != nil || version == newest {
		return err
	}
	// A second process can be faster, for example the command "admin".
	unlock, err := lockFolder(path)
	if err != nil {
		return err
	}
	defer unlock()
	if version, err = dbVersion(db, first); err != nil || version >= newest {
		return err
	}
	if version > 0 {
		log.Printf("%s: update from the schema %d to %d", filepath.Base(path), version, newest)
		if err := copyDB(db, copyOf(path, version)); err != nil {
			return fmt.Errorf("the update of the database did not start, because the copy of it failed: %w", err)
		}
	}
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	// If a step replaces a table, the foreign keys would delete the rows of other tables.
	if _, err := c.ExecContext(ctx, "PRAGMA foreign_keys=0"); err != nil {
		return err
	}
	defer c.ExecContext(ctx, "PRAGMA foreign_keys=1")
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if version == 0 {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		version = first
	}
	for i, step := range steps[version-first:] {
		if _, err := tx.Exec(step); err != nil {
			return fmt.Errorf("the update of the database to the schema %d failed, and nothing changed: %w", version+i+1, err)
		}
	}
	if broken, err := rows(tx, "PRAGMA foreign_key_check"); err != nil || len(broken) > 0 {
		return errors.Join(err, fmt.Errorf("the update of the database failed, and nothing changed: %d rows have no parent", len(broken)))
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", newest)); err != nil {
		return err
	}
	return tx.Commit()
}

// lockFolder stops other processes until the caller calls unlock.
func lockFolder(path string) (unlock func() error, err error) {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d.Close, nil
}

// dbVersion returns 0 for a new database.
func dbVersion(db interface {
	QueryRow(string, ...any) *sql.Row
}, first int) (version int, err error) {
	var tables int
	if err := db.QueryRow("SELECT (SELECT user_version FROM pragma_user_version),COUNT(*) FROM sqlite_master").Scan(&version, &tables); err != nil {
		return 0, err
	}
	switch {
	case tables == 0:
		return 0, nil
	case version < first:
		return 0, fmt.Errorf("the database has the schema %d from a time before version 1.0.0. The first schema that can get an update is %d", version, first)
	}
	return version, nil
}

// copyDB makes a complete copy that only this user can read.
func copyDB(db *sql.DB, path string) error {
	part := path + ".part"
	if err := os.WriteFile(part, nil, 0o600); err != nil { // This also makes an old part empty.
		return err
	}
	if _, err := db.Exec("VACUUM INTO ?", part); err != nil {
		os.Remove(part)
		return err
	}
	return os.Rename(part, path)
}

type querier interface {
	Query(string, ...any) (*sql.Rows, error)
}

// rows runs a query and returns each row as a JSON-ready map.
func rows(q querier, query string, args ...any) ([]map[string]any, error) {
	rs, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	out := []map[string]any{}
	for rs.Next() {
		vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			if b, ok := vals[i].([]byte); ok {
				vals[i] = string(b)
			}
			m[c] = vals[i]
		}
		out = append(out, m)
	}
	return out, rs.Err()
}

func row(q querier, query string, args ...any) (map[string]any, error) {
	r, err := rows(q, query, args...)
	if err != nil {
		return nil, err
	}
	if len(r) == 0 {
		return nil, sql.ErrNoRows
	}
	return r[0], nil
}

func likeArg(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}
