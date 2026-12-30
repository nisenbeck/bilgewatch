package server

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

//go:embed official_images.txt
var officialList string

var officialImages = strings.Fields(officialList)

// Credentials from the settings page are in registries.json. The tools read a Docker config
// that has these entries and the entries of a mounted Docker config.

type credential struct {
	Host     string `json:"host"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
	Mounted  bool   `json:"mounted"`
}

func (a *App) credentialsFile() string { return filepath.Join(a.cfg.DataDir, "registries.json") }

func configKey(host string) string {
	if host == docker.Hub {
		return "https://index.docker.io/v1/"
	}
	return host
}

func hostFromKey(k string) string {
	k = strings.TrimPrefix(strings.TrimPrefix(k, "https://"), "http://")
	k, _, _ = strings.Cut(k, "/")
	if k == "index.docker.io" || k == "registry-1.docker.io" {
		return docker.Hub
	}
	return k
}

func (a *App) storedCredentials() ([]credential, error) {
	b, err := os.ReadFile(a.credentialsFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var cs []credential
	return cs, json.Unmarshal(b, &cs)
}

func (a *App) mountedCredentials() []credential {
	if a.cfg.DockerConfig == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(a.cfg.DockerConfig, "config.json"))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("docker config: %v", err)
		}
		return nil
	}
	var cfg struct {
		Auths map[string]struct{ Auth, Username, Password string }
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Printf("docker config: %v", err)
		return nil
	}
	var out []credential
	for k, v := range cfg.Auths {
		c := credential{Host: hostFromKey(k), User: v.Username, Password: v.Password, Mounted: true}
		if d, err := base64.StdEncoding.DecodeString(v.Auth); err == nil && v.Auth != "" {
			c.User, c.Password, _ = strings.Cut(string(d), ":")
		}
		if c.Password != "" {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(x, y credential) int { return strings.Compare(x.Host, y.Host) })
	return out
}

// credentials returns all entries. An entry from the settings page replaces a mounted entry.
func (a *App) credentials() ([]credential, error) {
	out, err := a.storedCredentials()
	if err != nil {
		return nil, err
	}
	for _, m := range a.mountedCredentials() {
		if !slices.ContainsFunc(out, func(c credential) bool { return c.Host == m.Host }) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (a *App) credentialFor(host string) *credential {
	cs, err := a.credentials()
	if err != nil {
		log.Printf("registry credentials: %v", err)
	}
	for _, c := range cs {
		if c.Host == host {
			return &c
		}
	}
	return nil
}

// writeDockerConfig makes the config file that Trivy and Syft read.
func (a *App) writeDockerConfig() error {
	cs, err := a.credentials()
	if err != nil {
		return err
	}
	auths := map[string]map[string]string{}
	for _, c := range cs {
		auths[configKey(c.Host)] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(c.User + ":" + c.Password))}
	}
	if err := os.MkdirAll(a.runner().DockerConfigDir(), 0o700); err != nil {
		return err
	}
	return common.WritePrivate(filepath.Join(a.runner().DockerConfigDir(), "config.json"), map[string]any{"auths": auths})
}

func (a *App) saveCredential(c credential) error {
	a.credMu.Lock()
	defer a.credMu.Unlock()
	cs, err := a.storedCredentials()
	if err != nil {
		return err
	}
	cs = slices.DeleteFunc(cs, func(x credential) bool { return x.Host == c.Host })
	if c.Password != "" {
		cs = append(cs, c)
	}
	slices.SortFunc(cs, func(x, y credential) int { return strings.Compare(x.Host, y.Host) })
	if err := common.WritePrivate(a.credentialsFile(), cs); err != nil {
		return err
	}
	return a.writeDockerConfig()
}

var (
	errNoAccess    = errors.New("the registry does not have this image, or it needs a login")
	errBadLogin    = errors.New("the registry does not accept this user name and password")
	challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)
	registryClient = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) >= 10 {
			return errors.New("the registry sends a redirect that is not permitted")
		}
		return nil
	}}
)

const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

func apiHost(host string) string {
	if host == docker.Hub {
		return "registry-1.docker.io"
	}
	return host
}

// token does the login that the registry asks for and returns the Authorization header.
func token(ctx context.Context, challenge, scope string, c *credential) (string, error) {
	kind, _, _ := strings.Cut(challenge, " ")
	if strings.EqualFold(kind, "basic") {
		if c == nil {
			return "", errNoAccess
		}
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.User+":"+c.Password)), nil
	}
	p := map[string]string{}
	for _, m := range challengeParam.FindAllStringSubmatch(challenge, -1) {
		p[strings.ToLower(m[1])] = m[2]
	}
	u, err := url.Parse(p["realm"])
	if err != nil || u.Scheme != "https" || !strings.EqualFold(kind, "bearer") {
		return "", errors.New("the registry asks for a login method that is not supported")
	}
	q := u.Query()
	if p["service"] != "" {
		q.Set("service", p["service"])
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", err
	}
	if c != nil {
		req.SetBasicAuth(c.User, c.Password)
	}
	r, err := registryClient.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode == 401 || r.StatusCode == 403 {
		if c != nil {
			return "", errBadLogin
		}
		return "", errNoAccess
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if r.StatusCode != 200 {
		return "", fmt.Errorf("registry login: %s", r.Status)
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&t); err != nil {
		return "", err
	}
	if t.Token == "" {
		t.Token = t.AccessToken
	}
	return "Bearer " + t.Token, nil
}

func registryCall(ctx context.Context, method, host, path, scope string, c *credential) (*http.Response, error) {
	auth := ""
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, "https://"+apiHost(host)+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", manifestTypes)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		r, err := registryClient.Do(req)
		if err != nil {
			return nil, err
		}
		if r.StatusCode == 401 && try == 0 {
			r.Body.Close()
			if r.Request.URL.Host != apiHost(host) {
				return nil, errNoAccess // The target of a redirect must not get the login of this registry.
			}
			if auth, err = token(ctx, r.Header.Get("WWW-Authenticate"), scope, c); err != nil {
				return nil, err
			}
			continue
		}
		return r, nil
	}
}

// checkLogin tests a credential before the program keeps it.
func checkLogin(ctx context.Context, c credential) error {
	r, err := registryCall(ctx, "GET", c.Host, "/v2/", "", &c)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode == 401 || r.StatusCode == 403 {
		return errBadLogin
	}
	if r.StatusCode != 200 {
		return fmt.Errorf("the registry answers with %s", r.Status)
	}
	return nil
}

func (a *App) remoteDigest(ctx context.Context, n docker.ImageName) (string, error) {
	r, err := registryCall(ctx, "HEAD", n.Host, "/v2/"+n.Repo+"/manifests/"+n.Tag, "repository:"+n.Repo+":pull", a.credentialFor(n.Host))
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode == 401 || r.StatusCode == 403 || r.StatusCode == 404 {
		return "", errNoAccess
	}
	d := r.Header.Get("Docker-Content-Digest")
	if r.StatusCode != 200 || d == "" {
		return "", fmt.Errorf("the registry answers with %s", r.Status)
	}
	return d, nil
}

const maxTags = 50000

var nextLink = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?next"?`)

// remoteTags reads all pages of the tag list. Some registries send the oldest tags first.
func (a *App) remoteTags(ctx context.Context, n docker.ImageName) ([]string, error) {
	var tags []string
	path := "/v2/" + n.Repo + "/tags/list?n=1000"
	for page := 0; page < 20 && path != ""; page++ {
		more, next, err := tagPage(ctx, n, path, a.credentialFor(n.Host))
		if err != nil {
			return nil, err
		}
		more = slices.DeleteFunc(more, func(s string) bool {
			return len(s) > 128 || strings.HasSuffix(s, ".sig") || strings.HasPrefix(s, "sha256-")
		})
		if tags, path = append(tags, more...), next; len(tags) > maxTags {
			return nil, errors.New("the registry sends too many tags")
		}
	}
	sortTags(tags)
	return tags, nil
}

func tagPage(ctx context.Context, n docker.ImageName, path string, c *credential) (tags []string, next string, err error) {
	r, err := registryCall(ctx, "GET", n.Host, path, "repository:"+n.Repo+":pull", c)
	if err != nil {
		return nil, "", err
	}
	defer r.Body.Close()
	if r.StatusCode == 401 || r.StatusCode == 403 || r.StatusCode == 404 {
		return nil, "", errNoAccess
	}
	if r.StatusCode != 200 {
		return nil, "", fmt.Errorf("the registry answers with %s", r.Status)
	}
	var t struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&t); err != nil {
		return nil, "", err
	}
	return t.Tags, nextPage(r.Header.Get("Link"), n.Repo), nil
}

// nextPage takes only the query of the link, so the registry cannot send the login to a different address.
func nextPage(link, repo string) string {
	m := nextLink.FindStringSubmatch(link)
	if m == nil {
		return ""
	}
	u, err := url.Parse(m[1])
	if err != nil || u.RawQuery == "" {
		return ""
	}
	return "/v2/" + repo + "/tags/list?" + u.RawQuery
}

var versionTag = regexp.MustCompile(`^v?\d+(\.\d+)*$`)

// sortTags puts "latest" first, then versions from new to old, then all other tags.
func sortTags(tags []string) {
	rank := func(t string) int {
		switch {
		case t == "latest":
			return 0
		case versionTag.MatchString(t):
			return 1
		}
		return 2
	}
	slices.SortFunc(tags, func(x, y string) int { return cmp.Or(rank(x)-rank(y), naturalCompare(y, x)) })
}

// possibleHost is false for names like "sail-8.5": the last part of a domain is never a number.
func possibleHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	last := host[strings.LastIndex(host, ".")+1:]
	return net.ParseIP(strings.Trim(host, "[]")) != nil || strings.Trim(last, "0123456789") != ""
}

// imageOrigin tells if an image comes from a registry. This is important for privacy:
// the name of an image that was built here must not go to Docker Hub.
func imageOrigin(name string, im docker.ImageInspect) string {
	n := docker.ParseName(name)
	switch {
	case strings.HasPrefix(name, "untagged:") || strings.Contains(name, "@"):
		return "unknown"
	case len(im.RepoDigests) == 0 || !possibleHost(n.Host):
		return "local"
	case n.Host != docker.Hub:
		return "registry" // The question goes to the registry in the name, not to a third party.
	}
	if official, ok := strings.CutPrefix(n.Repo, "library/"); ok {
		if slices.Contains(officialImages, official) {
			return "registry"
		}
		return "local"
	}
	// Docker gives a built image its tag immediately after the build. A pulled image is older.
	// The time zone of the builder is also a sign: registries usually have UTC times.
	created, err1 := time.Parse(time.RFC3339, im.Created)
	tagged, err2 := time.Parse(time.RFC3339, im.Metadata.LastTagTime)
	if err1 != nil || err2 != nil || tagged.Sub(created).Abs() < 30*time.Minute || !strings.HasSuffix(im.Created, "Z") {
		return "local"
	}
	return "registry"
}

// checkRegistries looks for newer images behind the same tag and for tags with a newer version.
func (a *App) checkRegistries(ctx context.Context) {
	if a.setting("check_updates") != "1" || !a.updating.TryLock() {
		return
	}
	defer a.updating.Unlock()
	a.checkUpdates(ctx)
	if err := a.checkNotices(ctx); err != nil {
		log.Printf("notices of the makers: %v", err)
	}
	if err := a.checkUpgrades(ctx); err != nil {
		log.Printf("newer versions: %v", err)
	}
	if a.setting("check_updates") != "1" {
		return
	}
	if err := a.queueUpgrades(); err != nil {
		log.Printf("newer versions: %v", err)
	}
}

// remoteTime limits the questions for the images of other hosts in one check.
const remoteTime = 30 * time.Minute

// knownRegistries returns the registries that Bilgewatch asks about images of other hosts. An attacker on
// one of these hosts can report each name. Without this limit, the attacker could select the servers to
// which Bilgewatch connects.
func (a *App) knownRegistries() (map[string]bool, error) {
	out := map[string]bool{docker.Hub: true}
	cs, err := a.credentials()
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		out[c.Host] = true
	}
	ts, err := rows(a.db, "SELECT name FROM targets WHERE host_id=0 AND present=1 AND (kind='registry' OR kind='image' AND origin='registry')")
	for _, t := range ts {
		out[docker.ParseName(t["name"].(string)).Host] = true
	}
	return out, err
}

func (a *App) checkUpdates(ctx context.Context) {
	ts, err := rows(a.db, `SELECT id,name,image_id,host_id FROM targets
		WHERE kind='image' AND present=1 AND enabled=1 AND update_checked<? ORDER BY host_id>0,in_use DESC,id`, common.Now()-20*3600)
	if err != nil {
		log.Printf("registry check: %v", err)
		return
	}
	known, err := a.knownRegistries()
	if err != nil {
		log.Printf("registry check: %v", err)
		return
	}
	end := time.Now().Add(remoteTime)
	reports := map[int64]agent.Report{}
	for _, t := range ts {
		if ctx.Err() != nil || a.setting("check_updates") != "1" { // A user can turn the check off while it runs.
			return
		}
		name := t["name"].(string)
		var im docker.ImageInspect
		host := t["host_id"].(int64)
		if host != 0 && time.Now().After(end) {
			return // The next check continues with the others.
		}
		rep, ok := reports[host]
		if !ok {
			rep, _ = a.hostReport(host) // Without a report, there is no inventory.
			reports[host] = rep
		}
		if rep.Inventory == nil {
			continue
		}
		i := slices.IndexFunc(rep.Inventory.Images, func(x docker.Image) bool { return x.Name == name && x.ImageID == t["image_id"] })
		if i < 0 {
			continue
		}
		im = rep.Inventory.Images[i].Info
		origin, state := imageOrigin(name, im), ""
		if origin == "registry" && host != 0 && !known[docker.ParseName(name).Host] {
			state = "not_checked"
		} else if origin == "registry" {
			var dns *net.DNSError
			d, err := a.remoteDigest(ctx, docker.ParseName(name))
			switch {
			case errors.Is(err, errNoAccess) || errors.Is(err, errBadLogin):
				state = "no_access"
			case errors.As(err, &dns) && dns.IsNotFound:
				origin = "local" // For example "sail-8.5/app": the first part looks like a host, but it is a name.
			case err != nil:
				state = "error"
				log.Printf("registry check %q: %v", name, err)
			case slices.ContainsFunc(im.RepoDigests, func(x string) bool { return strings.HasSuffix(x, "@"+d) }):
				state = "current"
			default:
				state = "available"
			}
			time.Sleep(200 * time.Millisecond)
		}
		checked := common.Now()
		if state == "error" {
			checked -= 19 * 3600 // Try again in one hour.
		}
		if _, err := a.db.Exec("UPDATE targets SET origin=?,update_state=?,update_checked=? WHERE id=? AND image_id=?", origin, state, checked, t["id"], t["image_id"]); err != nil {
			log.Printf("registry check: %v", err)
		}
		if origin != "registry" { // The image was built here now. Its name must not go to a registry again.
			if _, err := a.db.Exec("DELETE FROM upgrades WHERE target_id=?", t["id"]); err != nil {
				log.Printf("registry check: %v", err)
			}
		}
	}
}

var registryHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

func (a *App) getRegistries(http.ResponseWriter, *http.Request) (any, error) {
	cs, err := a.credentials()
	if err != nil {
		return nil, err
	}
	out := []credential{}
	for _, c := range cs {
		c.Password = "" // The API never sends a password.
		out = append(out, c)
	}
	return out, nil
}

func (a *App) addRegistry(_ http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Host     string `json:"host"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := body(r, &in); err != nil {
		return nil, err
	}
	c := credential{Host: hostFromKey(strings.ToLower(strings.TrimSpace(in.Host))), User: strings.TrimSpace(in.User), Password: strings.TrimSpace(in.Password)}
	if !registryHost.MatchString(c.Host) || !strings.Contains(c.Host, ".") {
		return nil, bad("This is not a valid registry. Example: ghcr.io")
	}
	if c.User == "" || c.Password == "" || strings.Contains(c.User, ":") {
		return nil, bad("Enter a user name and a password or token.")
	}
	if err := checkLogin(r.Context(), c); err != nil {
		return nil, bad("The login failed: %v", err)
	}
	if err := a.saveCredential(c); err != nil {
		return nil, err
	}
	note(r, "%s, user %s", c.Host, c.User) // Never the password.
	// Images that had no access before get a new check.
	_, err := a.db.Exec("UPDATE targets SET update_checked=0,upgrade_checked=0 WHERE update_state='no_access' OR kind='registry'")
	return okay, err
}

func (a *App) deleteRegistry(_ http.ResponseWriter, r *http.Request) (any, error) {
	host := r.PathValue("host")
	cs, err := a.storedCredentials()
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(cs, func(c credential) bool { return c.Host == host }) {
		return nil, common.Fail(404, "There is no saved login for this registry.")
	}
	if err := a.saveCredential(credential{Host: host}); err != nil {
		return nil, err
	}
	note(r, "%s", host)
	return okay, nil
}

func (a *App) getTags(_ http.ResponseWriter, r *http.Request) (any, error) {
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	if !imageRef.MatchString(ref) {
		return nil, bad("This is not a valid image reference.")
	}
	tags, err := a.remoteTags(r.Context(), docker.ParseName(ref))
	if err != nil {
		return nil, bad("%v", err)
	}
	return map[string]any{"tags": tags[:min(len(tags), 200)]}, nil
}
