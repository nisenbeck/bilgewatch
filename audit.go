package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"slices"
)

// The audit log shows who changed what. The web interface can only read it.

const auditDays = 365

// These names are in the column for the user if no person of the web interface made the change.
const (
	byItself  = "(automatic)"
	byCommand = "(command on the server)"
)

type handler = func(http.ResponseWriter, *http.Request) (any, error)

type auditEntry struct {
	detail  string
	changed bool
}

type auditKey struct{}

// note writes down what a handler changed. Call it immediately after the change:
// if a later step fails, the audit log still gets the entry.
func note(r *http.Request, f string, args ...any) {
	if e, ok := r.Context().Value(auditKey{}).(*auditEntry); ok {
		e.detail, e.changed = fmt.Sprintf(f, args...), true
	}
}

// change wraps each handler that writes. Only an admin can use it, and each change gets an audit entry.
func (a *App) change(action string, f handler) http.HandlerFunc {
	return a.adminOnly(func(w http.ResponseWriter, r *http.Request) (any, error) {
		var e auditEntry
		v, err := f(w, r.WithContext(context.WithValue(r.Context(), auditKey{}, &e)))
		if !e.changed {
			return v, err
		}
		if err != nil {
			e.detail += " (a later step failed)"
		}
		if aerr := a.audit(a.user(r), action, e.detail); aerr != nil && err == nil {
			return nil, fmt.Errorf("the change is active, but it is not in the audit log: %w", aerr)
		}
		return v, err
	})
}

func (a *App) adminOnly(f handler) http.HandlerFunc {
	return handle(func(w http.ResponseWriter, r *http.Request) (any, error) {
		if !a.isAdmin(r) {
			log.Printf("audit: refused %s %q for user %q", r.Method, r.URL.Path, a.user(r))
			return nil, httpError{403, "Only an admin can do this."}
		}
		return f(w, r)
	})
}

// isAdmin is true for all users if ADMINS is not set.
func (a *App) isAdmin(r *http.Request) bool {
	return !a.cfg.Roles || slices.Contains(a.cfg.Admins, a.user(r))
}

// audit also writes to the container log. A person who can change the database cannot change that copy.
func (a *App) audit(user, action, detail string) error {
	log.Printf("audit: %q: %s: %q", user, action, detail)
	_, err := a.db.Exec("INSERT INTO audit(at,user,action,detail) VALUES(?,?,?,?)", now(), user, action, detail)
	return err
}

func (a *App) getAudit(http.ResponseWriter, *http.Request) (any, error) {
	return rows(a.db, "SELECT at,user,action,detail FROM audit ORDER BY at DESC,id DESC LIMIT 1000")
}

// keepAudit copies the present audit log into a database that will replace the present one.
// Without this, a restore would remove the newest entries.
func (a *App) keepAudit(to *sql.DB, restored string) error {
	es, err := rows(a.db, "SELECT at,user,action,detail FROM audit ORDER BY id")
	if err != nil {
		return err
	}
	tx, err := to.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range es {
		if _, err := tx.Exec("INSERT INTO audit(at,user,action,detail) SELECT ?1,?2,?3,?4 WHERE NOT EXISTS(SELECT 1 FROM audit WHERE at=?1 AND user=?2 AND action=?3 AND detail=?4)", e["at"], e["user"], e["action"], e["detail"]); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("INSERT INTO audit(at,user,action,detail) VALUES(?,?,'Backup restored',?)", now(), byCommand, restored); err != nil {
		return err
	}
	return tx.Commit()
}

// automatic runs a query that ends exceptions or exclusions. Each row of the result is one audit entry.
func (a *App) automatic(action, query string, args ...any) (int, error) {
	es, err := rows(a.db, query, args...)
	if err != nil {
		return 0, err
	}
	for _, e := range es {
		if err := a.audit(byItself, action, fmt.Sprint(e["detail"])); err != nil {
			return len(es), err
		}
	}
	return len(es), nil
}

// endExclusions includes each target again when the end date of its exclusion is in the past.
func (a *App) endExclusions() error {
	n, err := a.automatic("Exclusion ended", "UPDATE targets SET enabled=1,"+noExclusion+" WHERE enabled=0 AND excluded_until>0 AND excluded_until<=? RETURNING ("+fullName+" WHERE t.id=targets.id) detail", now())
	if err != nil || n == 0 {
		return err
	}
	return a.snapshot()
}

const noExclusion = "excluded_reason='',excluded_by='',excluded_at=0,excluded_until=0"
