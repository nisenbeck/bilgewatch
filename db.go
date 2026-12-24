package main

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"strings"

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

const schema = `
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, image_id TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0,
  containers TEXT NOT NULL DEFAULT '[]', running INTEGER NOT NULL DEFAULT 0, in_use INTEGER NOT NULL DEFAULT 0,
  present INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  scanned_image_id TEXT NOT NULL DEFAULT '', last_scan_at INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '', eol INTEGER NOT NULL DEFAULT 0, diff_ids TEXT NOT NULL DEFAULT '',
  pkg_count INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  UNIQUE(kind,name));
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  status TEXT NOT NULL, trigger TEXT NOT NULL, requested_by TEXT NOT NULL DEFAULT '',
  queued_at INTEGER NOT NULL, started_at INTEGER NOT NULL DEFAULT 0, finished_at INTEGER NOT NULL DEFAULT 0,
  critical INTEGER NOT NULL DEFAULT 0, high INTEGER NOT NULL DEFAULT 0, medium INTEGER NOT NULL DEFAULT 0, low INTEGER NOT NULL DEFAULT 0,
  new INTEGER NOT NULL DEFAULT 0, resolved INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS scans_target ON scans(target_id,id);
CREATE INDEX IF NOT EXISTS scans_status ON scans(status);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  fp TEXT NOT NULL, class TEXT NOT NULL, rule TEXT NOT NULL, pkg TEXT NOT NULL DEFAULT '', eco TEXT NOT NULL DEFAULT '',
  installed TEXT NOT NULL DEFAULT '', fixed TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
  sev INTEGER NOT NULL, location TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', layer TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, resolved_at INTEGER NOT NULL DEFAULT 0,
  baseline INTEGER NOT NULL DEFAULT 0, ignore_id INTEGER NOT NULL DEFAULT 0,
  UNIQUE(target_id,fp));
CREATE INDEX IF NOT EXISTS findings_rule ON findings(rule);
CREATE INDEX IF NOT EXISTS findings_open ON findings(resolved_at,ignore_id,sev);
CREATE TABLE IF NOT EXISTS rules(
  id TEXT PRIMARY KEY, class TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  resolution TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', refs TEXT NOT NULL DEFAULT '[]', cwe TEXT NOT NULL DEFAULT '',
  cvss REAL NOT NULL DEFAULT 0, published TEXT NOT NULL DEFAULT '',
  kev INTEGER NOT NULL DEFAULT 0, epss REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, added TEXT, ransomware INTEGER, action TEXT);
CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, score REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS packages(
  target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  name TEXT NOT NULL, version TEXT NOT NULL, eco TEXT NOT NULL, location TEXT NOT NULL, licenses TEXT NOT NULL, layer TEXT NOT NULL, src TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS packages_target ON packages(target_id);
CREATE INDEX IF NOT EXISTS packages_name ON packages(name);
CREATE TABLE IF NOT EXISTS layers(
  target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  idx INTEGER NOT NULL, diff_id TEXT NOT NULL, size INTEGER NOT NULL, command TEXT NOT NULL, created TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS layers_target ON layers(target_id);
CREATE TABLE IF NOT EXISTS ignores(
  id INTEGER PRIMARY KEY, rule TEXT NOT NULL, pkg TEXT NOT NULL DEFAULT '', target_id INTEGER REFERENCES targets(id) ON DELETE CASCADE,
  reason TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS snapshots(
  day TEXT NOT NULL, scope TEXT NOT NULL, critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, fixable INTEGER,
  PRIMARY KEY(day,scope));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-32000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(6)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// migrations change the first schema step by step. Never edit an entry: add a new one.
var migrations = []string{
	`ALTER TABLE targets ADD COLUMN sources TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN warning TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN image_name TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN exposed INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE targets ADD COLUMN origin TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN update_state TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN update_checked INTEGER NOT NULL DEFAULT 0;
	UPDATE targets SET sources='vuln,secret,misconfig' WHERE last_scan_at>0;
	CREATE TABLE lifecycles(product TEXT NOT NULL, cycle TEXT NOT NULL, eol TEXT NOT NULL, latest TEXT NOT NULL, PRIMARY KEY(product,cycle));
	CREATE TABLE target_products(target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
		name TEXT NOT NULL, version TEXT NOT NULL, product TEXT NOT NULL, cycle TEXT NOT NULL, PRIMARY KEY(target_id,product,version,name));
	CREATE INDEX findings_pkg ON findings(pkg);`,
	// Without this index, SQLite reads all open findings to get the findings of one target.
	`CREATE INDEX findings_target ON findings(target_id,resolved_at,ignore_id); ANALYZE;`,
	`ALTER TABLE targets ADD COLUMN project TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN service TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN workdir TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN wanted_image TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN upgrade_checked INTEGER NOT NULL DEFAULT 0;
	CREATE TABLE upgrades(target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE, name TEXT NOT NULL, pos INTEGER NOT NULL, PRIMARY KEY(target_id,name));
	DELETE FROM settings WHERE key='feed_lifecycles';`,
	// The image of the last attempt, also if that scan failed.
	`ALTER TABLE targets ADD COLUMN tried_image_id TEXT NOT NULL DEFAULT '';
	UPDATE targets SET tried_image_id=scanned_image_id;`,
	`CREATE TABLE audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
	CREATE INDEX audit_at ON audit(at);
	ALTER TABLE targets ADD COLUMN excluded_reason TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN excluded_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE targets ADD COLUMN excluded_at INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE targets ADD COLUMN excluded_until INTEGER NOT NULL DEFAULT 0;`,
	// host_id 0 is the server on which Bilgewatch runs. An ID must never come back for a different host.
	`CREATE TABLE hosts(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, hostname TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', token TEXT NOT NULL UNIQUE,
		ip TEXT NOT NULL, pin_ip INTEGER NOT NULL DEFAULT 1, last_ip TEXT NOT NULL DEFAULT '', refused_ip TEXT NOT NULL DEFAULT '', refused_at INTEGER NOT NULL DEFAULT 0,
		os TEXT NOT NULL DEFAULT '', kernel TEXT NOT NULL DEFAULT '', content TEXT NOT NULL DEFAULT '', code_by TEXT NOT NULL, enrolled_at INTEGER NOT NULL,
		accepted_by TEXT NOT NULL DEFAULT '', accepted_at INTEGER NOT NULL DEFAULT 0, last_report INTEGER NOT NULL DEFAULT 0,
		version TEXT NOT NULL DEFAULT '', docker INTEGER NOT NULL DEFAULT 0, docker_error TEXT NOT NULL DEFAULT '', dangling INTEGER NOT NULL DEFAULT 0, dangling_size INTEGER NOT NULL DEFAULT 0);
	CREATE TABLE host_codes(hash TEXT PRIMARY KEY, until INTEGER NOT NULL, created_by TEXT NOT NULL);
	-- Two hosts can have an image with the same name. SQLite cannot change a UNIQUE rule, so the table is made again.
	-- sbom_id is the image of which the contents are here. Only images of other hosts use it.
	CREATE TABLE targets_new(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, image_id TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, created INTEGER
		NOT NULL DEFAULT 0, containers TEXT NOT NULL DEFAULT '[]', running INTEGER NOT NULL DEFAULT 0, in_use INTEGER NOT NULL DEFAULT 0, present INTEGER NOT
		NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, scanned_image_id TEXT NOT NULL DEFAULT
		'', last_scan_at INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', eol INTEGER NOT NULL DEFAULT 0,
		diff_ids TEXT NOT NULL DEFAULT '', pkg_count INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', sources TEXT NOT NULL DEFAULT '', warning TEXT
		NOT NULL DEFAULT '', image_name TEXT NOT NULL DEFAULT '', exposed INTEGER NOT NULL DEFAULT 0, origin TEXT NOT NULL DEFAULT '', update_state TEXT NOT
		NULL DEFAULT '', update_checked INTEGER NOT NULL DEFAULT 0, project TEXT NOT NULL DEFAULT '', service TEXT NOT NULL DEFAULT '', workdir TEXT NOT NULL
		DEFAULT '', wanted_image TEXT NOT NULL DEFAULT '', upgrade_checked INTEGER NOT NULL DEFAULT 0, tried_image_id TEXT NOT NULL DEFAULT '',
		excluded_reason TEXT NOT NULL DEFAULT '', excluded_by TEXT NOT NULL DEFAULT '', excluded_at INTEGER NOT NULL DEFAULT 0, excluded_until INTEGER NOT
		NULL DEFAULT 0, host_id INTEGER NOT NULL DEFAULT 0, sbom_id TEXT NOT NULL DEFAULT '', UNIQUE(host_id,kind,name));
	INSERT INTO targets_new(id, kind, name, image_id, size, created, containers, running, in_use, present, enabled, first_seen, last_seen, scanned_image_id, last_scan_at,
		last_error, os, eol, diff_ids, pkg_count, note, sources, warning, image_name, exposed, origin, update_state, update_checked, project, service,
		workdir, wanted_image, upgrade_checked, tried_image_id, excluded_reason, excluded_by, excluded_at, excluded_until)
		SELECT id, kind, name, image_id, size, created, containers, running, in_use, present, enabled, first_seen, last_seen, scanned_image_id, last_scan_at,
		last_error, os, eol, diff_ids, pkg_count, note, sources, warning, image_name, exposed, origin, update_state, update_checked, project, service,
		workdir, wanted_image, upgrade_checked, tried_image_id, excluded_reason, excluded_by, excluded_at, excluded_until FROM targets;
	DROP TABLE targets;
	ALTER TABLE targets_new RENAME TO targets;`,
}

// migrate uses one connection without foreign keys. If they were on, a step that makes a table
// again would delete all rows that point to the table.
func migrate(db *sql.DB) error {
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	var v int
	if err := c.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v >= len(migrations) {
		return nil
	}
	if _, err := c.ExecContext(ctx, "PRAGMA foreign_keys=0"); err != nil {
		return err
	}
	defer c.ExecContext(ctx, "PRAGMA foreign_keys=1")
	for ; v < len(migrations); v++ {
		tx, err := c.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		const check = "SELECT COUNT(*) FROM pragma_foreign_key_check"
		var before, after int
		if err = tx.QueryRow(check).Scan(&before); err == nil {
			_, err = tx.Exec(migrations[v] + fmt.Sprintf(";PRAGMA user_version=%d", v+1))
		}
		if err == nil {
			err = tx.QueryRow(check).Scan(&after)
		}
		if err == nil && after > before {
			err = fmt.Errorf("%d rows point to nothing", after-before)
		}
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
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
