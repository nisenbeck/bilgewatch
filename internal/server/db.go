package server

import (
	"cmp"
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

// schemaVersion is in each database and in each backup.
const schemaVersion = 10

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

// A database from an earlier version does not have these tables. They have only data that the next check finds again.
const notices = "CREATE TABLE IF NOT EXISTS malware(eco TEXT NOT NULL, name TEXT NOT NULL, id TEXT NOT NULL, versions TEXT NOT NULL, PRIMARY KEY(eco,name,id)) WITHOUT ROWID;" +
	"CREATE INDEX IF NOT EXISTS malware_id ON malware(id);" +
	"CREATE TABLE IF NOT EXISTS image_notices(target_id INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE, checked INTEGER NOT NULL, text TEXT NOT NULL)" + reachTable + ratingTables + urgentTable

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-32000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(6)
	if err := prepareDB(db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(notices); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func prepareDB(db *sql.DB) error {
	var version, tables int
	if err := db.QueryRow("SELECT (SELECT user_version FROM pragma_user_version),COUNT(*) FROM sqlite_master").Scan(&version, &tables); err != nil {
		return err
	}
	switch {
	case version == schemaVersion:
		return nil
	case tables > 0:
		return fmt.Errorf("the database has the version %d, but this program needs %d", version, schemaVersion)
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema + fmt.Sprintf("PRAGMA user_version=%d;", schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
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
