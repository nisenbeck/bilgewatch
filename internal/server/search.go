package server

import (
	"net/http"
	"strings"
	"unicode/utf8"
)

// getSearch finds targets, findings and packages for the quick search. It does not use the filters of the menu, because
// the user looks for one thing by its name.
func (a *App) getSearch(_ http.ResponseWriter, r *http.Request) (any, error) {
	s := strings.TrimSpace(r.URL.Query().Get("q"))
	if n := utf8.RuneCountInString(s); n < 2 || n > 100 {
		return nil, bad("The search needs 2 to 100 characters.")
	}
	like := likeArg(s)
	first := like[1:] // The start of the name
	out := map[string]any{}
	for k, q := range map[string]string{
		"targets": `SELECT t.id,t.kind,t.name,t.host_id FROM targets t WHERE t.present=1 AND t.name LIKE ?1 ESCAPE '\'
			ORDER BY t.name LIKE ?2 ESCAPE '\' DESC,t.kind<>'host',t.in_use DESC,length(t.name),t.name,t.host_id LIMIT 8`,
		"rules": `SELECT r.id,r.title FROM rules r WHERE (r.id LIKE ?1 ESCAPE '\' OR r.title LIKE ?1 ESCAPE '\')
			AND EXISTS(SELECT 1 FROM findings f JOIN targets t ON t.id=f.target_id WHERE f.rule=r.id AND f.resolved_at=0 AND t.present=1 AND t.enabled=1)
			ORDER BY r.id LIKE ?2 ESCAPE '\' DESC,r.kev DESC,r.epss DESC,r.id LIMIT 6`,
		"packages": `SELECT n.name FROM (SELECT DISTINCT name FROM packages WHERE name LIKE ?1 ESCAPE '\') n
			WHERE EXISTS(SELECT 1 FROM packages p JOIN targets t ON t.id=p.target_id WHERE p.name=n.name AND t.present=1)
			ORDER BY n.name LIKE ?2 ESCAPE '\' DESC,length(n.name),n.name LIMIT 6`,
	} {
		l, err := rows(a.db, q, like, first)
		if err != nil {
			return nil, err
		}
		out[k] = l
	}
	return out, nil
}
