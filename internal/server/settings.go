package server

import (
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

var settingRules = map[string]*regexp.Regexp{
	requireTOTP:       regexp.MustCompile(`^[01]$`),
	"rescan_hours":    regexp.MustCompile(`^(0|6|12|24|72|168)$`),
	"rescan_time":     regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`),
	"scan_scope":      regexp.MustCompile(`^(all|in_use)$`),
	"auto_scan":       regexp.MustCompile(`^[01]$`),
	"scan_secrets":    regexp.MustCompile(`^[01]$`),
	"scan_runtimes":   regexp.MustCompile(`^[01]$`),
	"scan_upgrades":   regexp.MustCompile(`^[01]$`),
	"check_updates":   regexp.MustCompile(`^[01]$`),
	"scan_compromise": regexp.MustCompile(`^[01]$`),
	"scan_misconfig":  regexp.MustCompile(`^[01]$`),
}

func (a *App) getSettings(http.ResponseWriter, *http.Request) (any, error) {
	out := map[string]string{}
	for k := range settingRules {
		out[k] = a.setting(k)
	}
	out["timezone"] = time.Now().Format("MST (-07:00)")
	return out, nil
}

func (a *App) putSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	var in map[string]string
	if err := body(r, &in); err != nil {
		return nil, err
	}
	for k, v := range in {
		if re := settingRules[k]; re == nil || !re.MatchString(v) {
			return nil, bad("invalid value for %s", k)
		}
	}
	var changes []string
	for _, k := range slices.Sorted(maps.Keys(in)) {
		old := a.setting(k)
		if old == in[k] {
			continue
		}
		if err := a.setSetting(k, in[k]); err != nil {
			return nil, err
		}
		changes = append(changes, fmt.Sprintf("%s: %s → %s", k, old, in[k]))
		note(r, "%s", strings.Join(changes, ", "))
	}
	if in["check_updates"] == "0" {
		// Without the check, the earlier result becomes wrong.
		if _, err := a.db.Exec("UPDATE targets SET update_state='',update_checked=0,upgrade_checked=0; DELETE FROM upgrades"); err != nil {
			return nil, err
		}
	}
	return a.getSettings(w, r)
}

var defaultSettings = map[string]string{
	"rescan_hours": "24", "rescan_time": "03:00", "scan_scope": "in_use", "auto_scan": "1",
	"scan_secrets": "1", "scan_misconfig": "1", "scan_runtimes": "1", "check_updates": "1", "scan_upgrades": "1", "scan_compromise": "1", "last_full_run": "0",
	requireTOTP: "1", // Also the value if the database does not answer.
}

func (a *App) setting(k string) string {
	var v string
	if a.db.QueryRow("SELECT value FROM settings WHERE key=?", k).Scan(&v) != nil {
		return defaultSettings[k]
	}
	return v
}

func (a *App) setSetting(k, v string) error {
	_, err := a.db.Exec("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v)
	return err
}
