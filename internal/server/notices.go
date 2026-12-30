package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// An image can be the newest one of its tag and also be very old: the maker stopped, but the tag stays. Docker Hub
// knows if a repository is archived, and many makers write it into the description.

var hubAPI = "https://hub.docker.com/v2/repositories/"

const (
	// The maker says that there are no more updates.
	abandoned = "EXISTS(SELECT 1 FROM image_notices n WHERE n.target_id=t.id AND n.text<>'')"
	notice    = "COALESCE((SELECT n.text FROM image_notices n WHERE n.target_id=t.id),'')"
	// The findings that a new build of the image would correct. The date 1980 and earlier ones are not real.
	stuck = "(CASE WHEN t.kind='image' AND t.update_state='current' AND t.created>315532800 AND t.created<unixepoch()-45*86400 THEN " +
		`(SELECT COUNT(*) FROM findings f
			WHERE f.target_id=t.id AND f.resolved_at=0 AND f.ignore_id=0 AND f.class='vuln' AND f.sev>=3 AND f.fixed<>''
			AND f.location='') ELSE 0 END)`
)

type hubRepo struct {
	Status      string `json:"status_description"`
	Description string `json:"description"`
	Full        string `json:"full_description"`
}

const thisImage = `\bthis (?:docker )?(?:registry|repository|repo|image|project|container)\b`

var (
	repoEnded = regexp.MustCompile(`(?i)` + thisImage + `[^.]{0,40}\b(?:no longer|not) (?:being )?(?:actively )?(?:maintained|updated|supported)\b|` +
		thisImage + ` (?:is|was|has been)(?: \w+)? (?:deprecated|unmaintained|abandoned)\b|\bthis (?:docker )?image has (?:been )?moved\b`)
	tagEnded    = regexp.MustCompile(`(?i)\b(?:no longer|not) (?:being )?(?:actively )?(?:maintained|updated|supported)\b`)
	quotedTag   = regexp.MustCompile("`([^`]+)`")
	shortEnded  = regexp.MustCompile(`(?i)^\W*deprecated\b`)
	noticeTitle = regexp.MustCompile(`(?i)^deprecation notice\W*$`)
	sentenceEnd = regexp.MustCompile(`[.;!] `)
)

// noticeFor returns the text that tells that this tag gets no more updates, or nothing.
func noticeFor(r hubRepo, tag string) string {
	said := ""
	if shortEnded.MatchString(r.Description) || repoEnded.MatchString(r.Description) {
		said = r.Description
	}
	title := false
	for line := range strings.Lines(r.Full) {
		line = strings.Trim(strings.ReplaceAll(line, "**", ""), "#>*_ \t\r\n")
		if said != "" {
			break
		}
		if line == "" {
			continue
		}
		if title || repoEnded.MatchString(line) {
			said = line
		}
		title = noticeTitle.MatchString(line)
		for _, s := range sentenceEnd.Split(line, -1) { // For example "`*-3.5` and `*-3.6` tags are no longer updated".
			if !tagEnded.MatchString(s) {
				continue
			}
			for _, m := range quotedTag.FindAllStringSubmatch(s, -1) {
				if ok, _ := path.Match(m[1], tag); ok {
					said = s
				}
			}
		}
	}
	said = strings.TrimSpace(common.ControlChar.ReplaceAllString(strings.ToValidUTF8(said, ""), " "))
	if len(said) > 300 {
		said = common.CutText(said, 300) + "..."
	}
	if r.Status == "archived" {
		said = strings.TrimSpace("The repository is archived. " + said)
	}
	return said
}

var errHubBusy = errors.New("Docker Hub permits no more questions now")

func askHub(ctx context.Context, repo string) (r hubRepo, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", hubAPI+repo+"/", nil)
	if err != nil {
		return r, err
	}
	res, err := registryClient.Do(req)
	if err != nil {
		return r, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
		return r, json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&r)
	case 401, 403, 404: // A private repository
		return r, nil
	case 429:
		return r, errHubBusy
	}
	return r, fmt.Errorf("Docker Hub answers with %s", res.Status)
}

// checkNotices asks one time each day. Only names that come from Docker Hub go to it, see imageOrigin.
func (a *App) checkNotices(ctx context.Context) error {
	if _, err := a.db.Exec(`DELETE FROM image_notices WHERE target_id IN(SELECT id FROM targets WHERE present=0 OR kind='image'
		AND origin<>'registry')`); err != nil {
		return err
	}
	ts, err := rows(a.db, `SELECT t.id,t.name FROM targets t LEFT JOIN image_notices n ON n.target_id=t.id
		WHERE t.present=1 AND t.enabled=1 AND (t.kind='registry' OR t.kind='image' AND t.origin='registry') AND COALESCE(n.checked,0)<?
			ORDER BY t.host_id>0,t.in_use DESC,t.id`, common.Now()-20*3600)
	if err != nil {
		return err
	}
	type answer struct {
		hubRepo
		err error
	}
	answers, end := map[string]answer{}, time.Now().Add(remoteTime)
	for _, t := range ts {
		n := docker.ParseName(t["name"].(string))
		if n.Host != docker.Hub {
			continue
		}
		if ctx.Err() != nil || time.Now().After(end) || a.setting("check_updates") != "1" {
			return nil // The next check continues with the others.
		}
		r, ok := answers[n.Repo]
		if !ok {
			r.hubRepo, r.err = askHub(ctx, n.Repo)
			answers[n.Repo] = r
			if errors.Is(r.err, errHubBusy) {
				return r.err
			}
			if r.err != nil {
				log.Printf("notice for %q: %v", n.Repo, r.err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if r.err != nil {
			continue
		}
		if _, err := a.db.Exec(`INSERT INTO image_notices(target_id,checked,text) SELECT id,?,? FROM targets WHERE id=?
			ON CONFLICT(target_id) DO UPDATE SET checked=excluded.checked,text=excluded.text`, common.Now(), noticeFor(r.hubRepo, n.Tag), t["id"]); err != nil {
			return err
		}
	}
	return nil
}

// abandonedImages lists the images without more updates. An image without a container is only in the list if
// the user wants all images, or if a different image in the view has it as its base.
func (a *App) abandonedImages(imgs []imageRow, bases map[int64]*imageRow, where string, inUseOnly bool) (any, error) {
	all, err := rows(a.db, "SELECT * FROM (SELECT t.id,t.name,t.host_id,t.kind,t.running,t.in_use,t.exposed,t.created,"+notice+" notice,"+stuck+" stuck"+present+where+`)
		WHERE notice<>'' OR stuck>0 ORDER BY notice='',in_use DESC,stuck DESC,name`)
	if err != nil {
		return nil, err
	}
	users := map[int64][]string{}
	for _, im := range imgs {
		if b := bases[im.id]; b != nil && im.enabled && (im.inUse || !inUseOnly) {
			users[b.id] = append(users[b.id], im.name)
		}
	}
	out := []map[string]any{}
	for _, t := range all {
		t["used_by"] = users[t["id"].(int64)]
		if !inUseOnly || t["in_use"] == int64(1) || users[t["id"].(int64)] != nil {
			out = append(out, t)
		}
	}
	return out, nil
}
