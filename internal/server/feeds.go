package server

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

// Threat data makes a priority possible: KEV lists CVEs with known attacks,
// EPSS gives the probability of an attack in the next 30 days.
// CISA refuses requests from some data centers. The second address is its official copy on GitHub.
var kevURLs = []string{
	"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	"https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
}

const (
	epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

func (a *App) feedLoop(ctx context.Context) {
	feeds := []struct {
		name   string
		every  int64
		update func(context.Context) error
	}{{"threats", 20 * 3600, a.updateFeeds}, {"lifecycles", 20 * 3600, a.updateLifecycles}, {"malware", 3000, a.updateMalware},
		{"releases", 20 * 3600, func(ctx context.Context) error { return a.updateReleases(ctx, releasesURL) }}}
	for {
		var problems []string
		for _, f := range feeds {
			last, _ := strconv.ParseInt(a.setting("feed_"+f.name), 10, 64)
			if common.Now()-last <= f.every {
				continue
			}
			if err := f.update(ctx); err != nil {
				log.Printf("feed %s: %v", f.name, err)
				problems = append(problems, f.name+": "+err.Error())
				continue
			}
			if f.every > 3600 || last == 0 {
				log.Printf("feed %s updated", f.name)
			}
			a.setSetting("feed_"+f.name, strconv.FormatInt(common.Now(), 10))
		}
		a.setSetting("feeds_error", strings.Join(problems, "; "))
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func fetch(ctx context.Context, url string, f func(io.Reader) error) error {
	return fetchLarge(ctx, url, 100<<20, 3*time.Minute, f)
}

func fetchLarge(ctx context.Context, url string, limit int64, wait time.Duration, f func(io.Reader) error) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode == 404 {
		return fmt.Errorf("%s: %w", url, docker.ErrNotFound)
	} else if r.StatusCode != 200 {
		return fmt.Errorf("%s: %s", url, r.Status)
	}
	return f(io.LimitReader(r.Body, limit))
}

type epssRow struct {
	cve   string
	score float64
}

func parseEPSS(r io.Reader) ([]epssRow, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	c := csv.NewReader(z)
	c.Comment, c.FieldsPerRecord = '#', -1
	var out []epssRow
	for {
		rec, err := c.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 2 || rec[0] == "cve" {
			continue
		}
		s, err := strconv.ParseFloat(rec[1], 64)
		if err != nil {
			return nil, err
		}
		out = append(out, epssRow{rec[0], s})
	}
}

type kevList struct {
	Vulnerabilities []struct{ CveID, DateAdded, RequiredAction, KnownRansomwareCampaignUse string }
}

// fetchKEV returns the list from the first address that works.
func fetchKEV(ctx context.Context, urls []string) (*kevList, error) {
	var errs []error
	for _, u := range urls {
		var kev kevList
		err := fetch(ctx, u, func(r io.Reader) error { return json.NewDecoder(r).Decode(&kev) })
		if err == nil && len(kev.Vulnerabilities) == 0 {
			err = fmt.Errorf("%s: the list is empty", u)
		}
		if err == nil {
			return &kev, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (a *App) updateFeeds(ctx context.Context) error {
	kev, err := fetchKEV(ctx, kevURLs)
	if err != nil {
		return err
	}
	var epss []epssRow
	if err := fetch(ctx, epssURL, func(r io.Reader) (err error) { epss, err = parseEPSS(r); return }); err != nil {
		return err
	}
	if len(epss) == 0 {
		return errors.New("the EPSS list is empty")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM kev; DELETE FROM epss"); err != nil {
		return err
	}
	ks, err := tx.Prepare("INSERT OR REPLACE INTO kev VALUES(?,?,?,?)")
	if err != nil {
		return err
	}
	for _, v := range kev.Vulnerabilities {
		if _, err := ks.Exec(v.CveID, v.DateAdded, v.KnownRansomwareCampaignUse == "Known", v.RequiredAction); err != nil {
			return err
		}
	}
	es, err := tx.Prepare("INSERT OR REPLACE INTO epss VALUES(?,?)")
	if err != nil {
		return err
	}
	for _, e := range epss {
		if _, err := es.Exec(e.cve, e.score); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE rules SET kev=EXISTS(SELECT 1 FROM kev WHERE cve=rules.id),epss=COALESCE((SELECT score FROM epss WHERE cve=rules.id),0) WHERE class='vuln'"); err != nil {
		return err
	}
	if err := applyIgnores(tx); err != nil { // An exception for a package ends for a CVE that is urgent now.
		return err
	}
	return tx.Commit()
}
