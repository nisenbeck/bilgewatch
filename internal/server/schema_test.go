package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bilgewatch/internal/common"
)

// Users have databases with the schema of version 1.0.0. If this test fails, you changed that schema. Undo this, and
// add a step to dbSteps or userSteps. Do not change a step that is in a release.
func TestFirstSchema(t *testing.T) {
	if h := common.HashOf(schema + notices + usersSchema)[:16]; h != "b3479a844fc76eaa" {
		t.Error("the first schema is different:", h)
	}
}

func schemaOf(t *testing.T, db *sql.DB) string {
	t.Helper()
	var s string
	if err := db.QueryRow("SELECT (SELECT user_version FROM pragma_user_version)||group_concat(sql,char(10)) FROM (SELECT sql FROM sqlite_master ORDER BY name)").Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// An update keeps all data, and the result is the same as a new database.
func TestUpdateOfDatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.db")
	open := func(path string, steps ...string) (*sql.DB, error) {
		t.Helper()
		defer func(old []string) { dbSteps = old }(dbSteps)
		dbSteps = steps
		db, err := openDB(path)
		if err == nil {
			t.Cleanup(func() { db.Close() })
		}
		return db, err
	}
	count := func(db *sql.DB, table string) (n int) {
		t.Helper()
		if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	db, err := open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO targets(id,kind,name,first_seen,last_seen) VALUES(1,'image','a',1,1); INSERT INTO findings(target_id,fp,class,rule,sev,first_seen,last_seen) VALUES(1,'x','vuln','CVE-1',3,1,1); INSERT INTO ignores(rule,reason,created_at) VALUES('CVE-1','known',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO packages VALUES(1234,'ssl','1','debian','','','','')"); err == nil {
		t.Error("the connection between the tables is missing")
	}
	if _, err := os.Stat(copyOf(path, firstSchema)); err == nil {
		t.Error("a copy without an update")
	}
	db.Close()

	// A step that fails changes nothing, also not the good step before it.
	add := "ALTER TABLE targets ADD COLUMN color TEXT NOT NULL DEFAULT 'red'"
	for _, bad := range []string{"no sql", "DELETE FROM targets"} {
		if db, err := open(path, add, bad); err == nil || !strings.Contains(err.Error(), "nothing changed") {
			t.Error(bad, db, err)
		}
	}
	// This step replaces a table to which other tables point.
	replace := "CREATE TABLE new AS SELECT * FROM targets WHERE 0; DROP TABLE new; CREATE TABLE t2(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, color TEXT NOT NULL); INSERT INTO t2 SELECT id,name,color FROM targets; DROP TABLE targets; ALTER TABLE t2 RENAME TO targets"
	db, err = open(path, add, replace)
	if err != nil {
		t.Fatal(err)
	}
	if count(db, "targets WHERE color='red'") != 1 || count(db, "findings") != 1 || count(db, "ignores") != 1 {
		t.Error("the update lost data")
	}
	if _, err := db.Exec("INSERT INTO packages VALUES(1234,'ssl','1','debian','','','','')"); err == nil {
		t.Error("the connection between the tables is off after the update")
	}
	fresh, err := open(filepath.Join(dir, "new.db"), add, replace)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := schemaOf(t, db), schemaOf(t, fresh); a != b {
		t.Errorf("an updated database is different from a new one:\n%s\n\n%s", a, b)
	}
	db.Close()
	if db, err = open(path, add, replace); err != nil || count(db, "findings") != 1 {
		t.Error("the second start:", err)
	}
	db.Close()

	// The way back: an old version refuses the new database and works with the copy.
	if _, err := open(path); err == nil || !strings.Contains(err.Error(), "the copy t.db.schema-10,") {
		t.Error(err)
	}
	os.Rename(copyOf(path, firstSchema), path+".x")
	if _, err := open(path); err == nil || !strings.Contains(err.Error(), "no copy") {
		t.Error(err)
	}
	os.Rename(path+".x", copyOf(path, firstSchema))
	// This database has two steps, so the check needs a version with fewer steps.
	all := dbSteps
	dbSteps = dbSteps[:1]
	err = checkBackup(path)
	dbSteps = all
	if err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Error(err)
	}
	if st, err := os.Stat(copyOf(path, firstSchema)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	if err := checkBackup(copyOf(path, firstSchema)); err != nil {
		t.Error("a backup of an older version:", err)
	}
	if db, err = open(copyOf(path, firstSchema)); err != nil || count(db, "findings") != 1 {
		t.Error(err)
	}
	db.Exec("PRAGMA user_version=5")
	db.Close()
	if _, err := open(copyOf(path, firstSchema)); err == nil || !strings.Contains(err.Error(), "schema 5") {
		t.Error(err)
	}
}

// The program and the command "admin" can start at the same time. Only one of them does the update and the copy.
func TestUpdateAtTheSameTime(t *testing.T) {
	defer func(old []string) { dbSteps = old }(dbSteps)
	dbSteps = nil
	path := filepath.Join(t.TempDir(), "t.db")
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	dbSteps = []string{"ALTER TABLE targets ADD COLUMN color TEXT NOT NULL DEFAULT 'red'"}
	errs := make(chan error)
	for range 8 {
		go func() {
			db, err := openDB(path)
			if err == nil {
				err = db.Close()
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	dbSteps = nil
	if err := checkBackup(copyOf(path, firstSchema)); err != nil {
		t.Error("the copy is not from the time before the update:", err)
	}
}

func TestUpdateOfUsers(t *testing.T) {
	dir := t.TempDir()
	// Version 1.0.0 did not give the file a number.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(usersSchema + "INSERT INTO users(name,role,password,created_at,created_by) VALUES('nico','admin','hash',1,'x')"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	defer func(old []string) { userSteps = old }(userSteps)
	for _, steps := range [][]string{nil, {"ALTER TABLE users ADD COLUMN mail TEXT NOT NULL DEFAULT ''"}} {
		userSteps = steps
		if db, err = openUsers(dir); err != nil {
			t.Fatal(err)
		}
		var hash string
		if err := db.QueryRow("SELECT password FROM users WHERE name='nico'").Scan(&hash); err != nil || hash != "hash" {
			t.Error(steps, hash, err)
		}
		db.Close()
	}
	a, _ := testApp(t)
	old := filepath.Join(a.cfg.DataDir, "users.db.schema-1")
	for age, stays := range map[time.Duration]bool{29 * 24 * time.Hour: true, 31 * 24 * time.Hour: false} {
		os.WriteFile(old, nil, 0o600)
		os.Chtimes(old, time.Now().Add(-age), time.Now().Add(-age))
		if err := a.housekeeping(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(old); (err == nil) != stays {
			t.Error(age, err)
		}
	}
}
