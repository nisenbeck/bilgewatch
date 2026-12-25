package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// The SBOM of a target has the packages from the Trivy report and the programs without a package
// from Syft. It has no vulnerabilities: these change each day, and they are in the findings.

type sbomFormat struct {
	trivy, syft, ext, mime string
	merge                  func(base, extra []byte) ([]byte, error)
}

var sbomFormats = map[string]sbomFormat{
	"":          {"cyclonedx", "cyclonedx-json", ".cdx.json", "application/vnd.cyclonedx+json", mergeCycloneDX},
	"cyclonedx": {"cyclonedx", "cyclonedx-json", ".cdx.json", "application/vnd.cyclonedx+json", mergeCycloneDX},
	"spdx":      {"spdx-json", "spdx-json", ".spdx.json", "application/spdx+json", mergeSPDX},
}

func (a *App) getSBOM(w http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	format, ok := sbomFormats[r.URL.Query().Get("format")]
	if !ok {
		return nil, bad("The format must be cyclonedx or spdx.")
	}
	var name, image, kind string
	var programs int
	var host int64
	if err := a.db.QueryRow("SELECT name,CASE WHEN kind IN('registry','candidate') THEN image_id ELSE scanned_image_id END,(SELECT COUNT(*) FROM packages p WHERE p.target_id=t.id AND p.eco=?),host_id,kind FROM targets t WHERE id=?", ecoBinary, id).Scan(&name, &image, &programs, &host, &kind); err != nil {
		return nil, err
	}
	f, err := os.Open(a.reportPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, httpError{404, "This target has no report."}
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	a.sbomMu.Lock() // Each export starts Trivy and Syft. One at a time keeps the load low.
	defer a.sbomMu.Unlock()
	if err := r.Context().Err(); err != nil {
		return nil, err // The browser did not wait.
	}
	dir, err := os.MkdirTemp(filepath.Join(a.cfg.DataDir, "tmp"), "sbom-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	in, out := filepath.Join(dir, "in.json"), filepath.Join(dir, "trivy.json")
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tf, err := os.Create(in)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(tf, z)
	if err = errors.Join(err, tf.Close()); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := a.runner().runTrivy(ctx, dir, []string{"convert", "--quiet", "--format", format.trivy, "--output", out, in}); err != nil {
		return nil, err
	}
	base, err := os.ReadFile(out)
	if err != nil {
		return nil, err
	}
	var extra []byte
	if programs > 0 {
		// An incomplete SBOM without a message would be wrong.
		list := a.programFile(id, kind, image)
		if !isRemote(kind) {
			list = filepath.Join(dir, "programs.json")
			if rep, err := a.hostImage(host, image); err == nil {
				if err := os.WriteFile(list, rep.Programs, 0o600); err != nil {
					return nil, err
				}
			}
		}
		if _, err := os.Stat(list); err != nil {
			return nil, httpError{409, "The list of programs without a package is not available. Scan the target again."}
		}
		out := filepath.Join(dir, "syft.json")
		if err := a.runner().runTool(ctx, dir, "syft", "convert", list, "--output", format.syft+"="+out); err != nil {
			return nil, err
		}
		if extra, err = os.ReadFile(out); err != nil {
			return nil, err
		}
	}
	doc, err := format.merge(base, extra)
	if err != nil {
		return nil, err
	}
	w.Header().Set("Content-Type", format.mime)
	w.Header().Set("Content-Disposition", `attachment; filename="`+regexp.MustCompile(`[^A-Za-z0-9.-]+`).ReplaceAllString(name, "_")+format.ext+`"`)
	w.Write(doc)
	return nil, nil
}

type rawObject = map[string]json.RawMessage

// decode reads one field of an object. A missing field is not an error.
func decode(o rawObject, key string, v any) error {
	if o[key] == nil {
		return nil
	}
	return json.Unmarshal(o[key], v)
}

// encode writes one field of an object.
func encode(o rawObject, key string, v any) (err error) {
	o[key], err = json.Marshal(v)
	return err
}

// mergeCycloneDX adds the components of extra to base. Extra can be empty.
func mergeCycloneDX(base, extra []byte) ([]byte, error) {
	var b rawObject
	if err := json.Unmarshal(base, &b); err != nil {
		return nil, err
	}
	delete(b, "vulnerabilities")
	if len(extra) == 0 {
		return json.Marshal(b)
	}
	type component struct {
		Ref  string `json:"bom-ref"`
		Purl string `json:"purl"`
		Type string `json:"type"`
	}
	type dependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
	type meta struct {
		Component component `json:"component"`
		Tools     struct {
			Components []json.RawMessage `json:"components"`
		} `json:"tools"`
	}
	var x, m rawObject
	var bm, xm meta
	var all, add []json.RawMessage
	var deps []dependency
	if err := errors.Join(json.Unmarshal(extra, &x), decode(b, "metadata", &m), decode(b, "metadata", &bm), decode(x, "metadata", &xm),
		decode(b, "components", &all), decode(x, "components", &add), decode(b, "dependencies", &deps)); err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, c := range all {
		var p component
		if err := json.Unmarshal(c, &p); err != nil {
			return nil, err
		}
		known[p.Purl] = p.Purl != ""
	}
	var refs []string
	for _, c := range add {
		var p component
		if err := json.Unmarshal(c, &p); err != nil {
			return nil, err
		}
		if !known[p.Purl] && p.Type != "operating-system" { // Trivy already writes the operating system.
			all, refs = append(all, c), append(refs, p.Ref)
		}
	}
	root := slices.IndexFunc(deps, func(d dependency) bool { return d.Ref == bm.Component.Ref })
	if root < 0 {
		deps = append(deps, dependency{Ref: bm.Component.Ref})
		root = len(deps) - 1
	}
	deps[root].DependsOn = append(deps[root].DependsOn, refs...)
	for _, r := range refs {
		deps = append(deps, dependency{r, []string{}})
	}
	for i := range deps {
		if deps[i].DependsOn == nil {
			deps[i].DependsOn = []string{}
		}
	}
	bm.Tools.Components = append(bm.Tools.Components, xm.Tools.Components...)
	if err := errors.Join(encode(m, "tools", bm.Tools), encode(b, "metadata", m), encode(b, "components", all), encode(b, "dependencies", deps)); err != nil {
		return nil, err
	}
	return json.Marshal(b)
}

// dropAdvisories removes the links to vulnerabilities from an SPDX package. Trivy also writes
// links without an address, and these make the document invalid.
func dropAdvisories(p *json.RawMessage) error {
	var o rawObject
	var refs, keep []json.RawMessage
	if err := json.Unmarshal(*p, &o); err != nil {
		return err
	}
	if err := decode(o, "externalRefs", &refs); err != nil {
		return err
	}
	for _, r := range refs {
		var t struct {
			Type string `json:"referenceType"`
		}
		if err := json.Unmarshal(r, &t); err != nil {
			return err
		}
		if t.Type != "advisory" {
			keep = append(keep, r)
		}
	}
	if len(keep) == len(refs) {
		return nil
	}
	delete(o, "externalRefs")
	if len(keep) > 0 {
		if err := encode(o, "externalRefs", keep); err != nil {
			return err
		}
	}
	b, err := json.Marshal(o)
	*p = b
	return err
}

// mergeSPDX adds the packages of extra to base. Extra can be empty.
func mergeSPDX(base, extra []byte) ([]byte, error) {
	var b rawObject
	var all []json.RawMessage
	if err := json.Unmarshal(base, &b); err != nil {
		return nil, err
	}
	if err := decode(b, "packages", &all); err != nil {
		return nil, err
	}
	for i := range all {
		if err := dropAdvisories(&all[i]); err != nil {
			return nil, err
		}
	}
	if len(extra) == 0 {
		err := encode(b, "packages", all)
		if err != nil {
			return nil, err
		}
		return json.Marshal(b)
	}
	type pkg struct {
		ID   string `json:"SPDXID"`
		Refs []struct {
			Type    string `json:"referenceType"`
			Locator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	}
	type relation struct {
		From string `json:"spdxElementId"`
		To   string `json:"relatedSpdxElement"`
		Type string `json:"relationshipType"`
	}
	purl := func(p pkg) string {
		for _, r := range p.Refs {
			if r.Type == "purl" {
				return r.Locator
			}
		}
		return ""
	}
	// The root is the image, and all packages belong to it.
	root := func(rs []json.RawMessage) (string, error) {
		for _, x := range rs {
			var r relation
			if err := json.Unmarshal(x, &r); err != nil {
				return "", err
			}
			if r.Type == "DESCRIBES" {
				return r.To, nil
			}
		}
		return "", errors.New("the SBOM has no root")
	}
	var x, info rawObject
	var add, rels, xrels []json.RawMessage
	var creators []string
	var xinfo struct {
		Creators []string `json:"creators"`
	}
	if err := json.Unmarshal(extra, &x); err != nil {
		return nil, err
	}
	if err := errors.Join(decode(x, "packages", &add), decode(b, "relationships", &rels), decode(x, "relationships", &xrels),
		decode(b, "creationInfo", &info), decode(x, "creationInfo", &xinfo)); err != nil {
		return nil, err
	}
	top, err := root(rels)
	if err != nil {
		return nil, err
	}
	xtop, err := root(xrels)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, c := range all {
		var p pkg
		if err := json.Unmarshal(c, &p); err != nil {
			return nil, err
		}
		known[purl(p)] = purl(p) != ""
	}
	for _, c := range add {
		var p pkg
		if err := json.Unmarshal(c, &p); err != nil {
			return nil, err
		}
		if p.ID == xtop || known[purl(p)] {
			continue
		}
		r, err := json.Marshal(relation{top, p.ID, "CONTAINS"})
		if err != nil {
			return nil, err
		}
		all, rels = append(all, c), append(rels, r)
	}
	if err := decode(info, "creators", &creators); err != nil {
		return nil, err
	}
	for _, c := range xinfo.Creators {
		if !slices.Contains(creators, c) {
			creators = append(creators, c)
		}
	}
	if err := errors.Join(encode(info, "creators", creators), encode(b, "creationInfo", info), encode(b, "packages", all), encode(b, "relationships", rels)); err != nil {
		return nil, err
	}
	return json.Marshal(b)
}
