package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Support dates from endoflife.date. The service asks for all known products,
// so it does not tell the site what is installed here.

var binaryProducts = map[string]string{
	"node": "nodejs", "php": "php", "python": "python", "redis": "redis", "postgresql": "postgresql", "nginx": "nginx", "mariadb": "mariadb",
	"mysql": "mysql", "go": "go", "ruby": "ruby", "httpd": "apache-http-server", "traefik": "traefik", "haproxy": "haproxy", "memcached": "memcached",
	"perl": "perl", "consul": "consul", "vault": "hashicorp-vault", "valkey": "valkey",
}

var libraryProducts = map[string]string{
	"django": "django", "laravel/framework": "laravel", "symfony/http-kernel": "symfony", "@angular/core": "angular", "next": "nextjs", "nuxt": "nuxt", "rails": "rails",
}

var libraryEcos = []string{"python-pkg", "pip", "poetry", "pipenv", "uv", "composer", "composer-vendor", "node-pkg", "npm", "yarn", "pnpm", "gemspec", "bundler"}

// Only the makers have packages with these names.
var makerProducts = map[string]string{
	"mysql-community-server": "mysql", "mysql-community-server-minimal": "mysql", "mongodb-org-server": "mongodb", "elasticsearch": "elasticsearch", "kibana": "kibana",
	"grafana": "grafana", "grafana-enterprise": "grafana", "gitlab-ce": "gitlab", "gitlab-ee": "gitlab", "docker-ce": "docker-engine", "kubelet": "kubernetes",
}

var (
	phpPackage  = regexp.MustCompile(`^php\d+\.\d+-common$`)
	pgPackage   = regexp.MustCompile(`^postgresql-\d+$`)
	versionHead = regexp.MustCompile(`^v?\d+(\.\d+)*`)
)

// productOf finds the lifecycle product of a package. Packages from the Linux distribution
// do not count, because the distribution supports them after the upstream support ends.
func productOf(eco, name, version string) string {
	name = strings.ToLower(name)
	switch {
	case eco == ecoBinary:
		return binaryProducts[name]
	case slices.Contains(libraryEcos, eco):
		return libraryProducts[name]
	case pgPackage.MatchString(name) && strings.Contains(version, "pgdg"):
		return "postgresql"
	case name == "nginx" && nginxOrg.MatchString(version):
		return "nginx"
	case name == "mariadb-server" && strings.Contains(version, "+maria"):
		return "mariadb"
	case phpPackage.MatchString(name) && sury.MatchString(version):
		return "php"
	case name == "nodejs" && strings.Contains(version, "nodesource"):
		return "nodejs"
	case name == "redis-server" && redisIO.MatchString(version):
		return "redis"
	}
	return makerProducts[name]
}

// matchCycle finds the release cycle: 8.4.28 agrees with 8.4, and 20.20.2 agrees with 20.
func matchCycle(version string, cycles map[string]bool) string {
	if _, after, ok := strings.Cut(version, ":"); ok {
		version = after
	}
	parts := strings.Split(strings.TrimPrefix(versionHead.FindString(version), "v"), ".")
	for n := len(parts); n > 0; n-- {
		if c := strings.Join(parts[:n], "."); cycles[c] {
			return c
		}
	}
	return ""
}

type cycle struct{ product, name, eol, latest string }

func parseCycles(product string, r io.Reader) ([]cycle, error) {
	var in []struct {
		Cycle  any `json:"cycle"`
		EOL    any `json:"eol"`
		Latest any `json:"latest"`
	}
	if err := json.NewDecoder(r).Decode(&in); err != nil {
		return nil, err
	}
	var out []cycle
	for _, c := range in {
		eol := ""
		switch v := c.EOL.(type) {
		case string:
			if _, err := time.Parse("2006-01-02", v); err == nil {
				eol = v
			}
		case bool:
			if v {
				eol = "1970-01-01" // The end is in the past, but the date is unknown.
			}
		}
		latest := ""
		if s, ok := c.Latest.(string); ok {
			latest = s
		}
		out = append(out, cycle{product, fmt.Sprint(c.Cycle), eol, latest})
	}
	return out, nil
}

func allProducts() []string {
	set := map[string]bool{}
	for _, m := range []map[string]string{binaryProducts, libraryProducts, makerProducts, repoProducts} {
		for p := range maps.Values(m) {
			set[p] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

func (a *App) updateLifecycles(ctx context.Context) error {
	var all []cycle
	for _, p := range allProducts() {
		if err := fetch(ctx, "https://endoflife.date/api/"+p+".json", func(r io.Reader) error {
			cs, err := parseCycles(p, r)
			all = append(all, cs...)
			return err
		}); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	old, err := rows(tx, "SELECT product,cycle,eol FROM lifecycles")
	if err != nil {
		return err
	}
	changed := lifecyclesChanged(old, all)
	if _, err := tx.Exec("DELETE FROM lifecycles"); err != nil {
		return err
	}
	for _, c := range all {
		if _, err := tx.Exec("INSERT OR REPLACE INTO lifecycles VALUES(?,?,?,?)", c.product, c.name, c.eol, c.latest); err != nil {
			return err
		}
	}
	if err := refreshProducts(tx, 0); err != nil {
		return err
	}
	if changed { // The choice of newer versions depends on this data.
		if _, err := tx.Exec("UPDATE targets SET upgrade_checked=0"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func lifecyclesChanged(old []map[string]any, all []cycle) bool {
	before, after := map[string]bool{}, map[string]bool{}
	for _, r := range old {
		before[fmt.Sprint(r["product"], "|", r["cycle"], "|", r["eol"])] = true
	}
	for _, c := range all {
		after[fmt.Sprint(c.product, "|", c.name, "|", c.eol)] = true
	}
	return !maps.Equal(before, after)
}

type dbtx interface {
	querier
	execer
}

// refreshProducts connects the packages of one target, or of all targets (0), with release cycles.
func refreshProducts(tx dbtx, targetID int64) error {
	cycles := map[string]map[string]bool{}
	rs, err := tx.Query("SELECT product,cycle FROM lifecycles")
	if err != nil {
		return err
	}
	for rs.Next() {
		var p, c string
		if err := rs.Scan(&p, &c); err != nil {
			rs.Close()
			return err
		}
		if cycles[p] == nil {
			cycles[p] = map[string]bool{}
		}
		cycles[p][c] = true
	}
	if rs.Close(); rs.Err() != nil {
		return rs.Err()
	}
	names := []any{targetID}
	marks := ""
	for _, m := range []map[string]string{binaryProducts, libraryProducts, makerProducts, {"mariadb-server": "", "nodejs": "", "redis-server": ""}} {
		for n := range m {
			names = append(names, n)
			marks += ",?"
		}
	}
	rs, err = tx.Query(`SELECT DISTINCT target_id,name,src,version,eco,CASE WHEN location='' THEN 'system' ELSE eco END
		FROM packages WHERE (?1=0 OR target_id=?1) AND (lower(name) IN(`+marks[1:]+") OR name GLOB 'postgresql-[0-9]*' OR name GLOB 'php[0-9]*-common')", names...)
	if err != nil {
		return err
	}
	type item struct {
		target                              int64
		name, version, product, cycle, kind string // The name is the one that the findings have.
	}
	var items []item
	for rs.Next() {
		var i item
		var name, eco string
		if err := rs.Scan(&i.target, &name, &i.name, &i.version, &eco, &i.kind); err != nil {
			rs.Close()
			return err
		}
		if i.product = productOf(eco, name, i.version); i.product != "" {
			if i.cycle = matchCycle(i.version, cycles[i.product]); i.cycle != "" {
				items = append(items, i)
			}
		}
	}
	if rs.Close(); rs.Err() != nil {
		return rs.Err()
	}
	if _, err := tx.Exec("DELETE FROM target_products WHERE ?1=0 OR target_id=?1", targetID); err != nil {
		return err
	}
	for _, i := range items {
		if _, err := tx.Exec("INSERT OR IGNORE INTO target_products(target_id,name,version,product,cycle,eco) VALUES(?,?,?,?,?,?)", i.target, i.name, i.version, i.product, i.cycle, i.kind); err != nil {
			return err
		}
	}
	return nil
}
