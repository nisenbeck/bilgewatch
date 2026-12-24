package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"
)

// Volumes without a container stay on the disk until somebody deletes them. Many images make a volume without a
// name, and each new test container leaves one more.

type dockerVolume struct {
	Name, CreatedAt string
	Labels          struct {
		Anonymous *string `json:"com.docker.volume.anonymous"`
	}
	UsageData *struct{ Size int64 }
}

type unusedVolumes struct {
	Anonymous     int      `json:"anonymous"` // Docker made the name.
	AnonymousSize int64    `json:"anonymous_size"`
	Named         []volume `json:"named"`
}

type volume struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"` // -1: not known yet
	Created int64  `json:"created"`
}

const (
	maxVolumes  = 500 // With a name
	volumeSizes = 12 * time.Hour
	sizeTimeout = 3 * time.Minute
)

// slow returns a client for calls that read the disk.
func (d *Docker) slow() *Docker {
	cl := *d.cl
	cl.Timeout = sizeTimeout
	return &Docker{d.base, &cl}
}

// UnusedVolumes lists the volumes without a container. This is a fast call, but it has no sizes.
func (d *Docker) UnusedVolumes(ctx context.Context) ([]dockerVolume, error) {
	var out struct{ Volumes []dockerVolume }
	err := d.get(ctx, "/volumes", url.Values{"filters": {`{"dangling":["true"]}`}}, &out)
	return out.Volumes, err
}

// VolumeSizes reads all volumes from the disk.
func (d *Docker) VolumeSizes(ctx context.Context) (map[string]int64, error) {
	var out struct{ Volumes []dockerVolume }
	if err := d.slow().get(ctx, "/system/df", url.Values{"type": {"volume"}}, &out); err != nil {
		return nil, err
	}
	sizes := map[string]int64{}
	for _, v := range out.Volumes {
		if v.UsageData != nil && v.UsageData.Size >= 0 {
			sizes[v.Name] = v.UsageData.Size
		}
	}
	return sizes, nil
}

// serveVolumes sends only the fields that this program knows. The paths and the options of the volumes stay in the proxy.
func serveVolumes(w http.ResponseWriter, r *http.Request, d *Docker, sizes bool) {
	q := r.URL.Query()
	if sizes {
		d, q = d.slow(), url.Values{"type": {"volume"}}
	}
	var v struct{ Volumes []dockerVolume }
	if err := d.get(r.Context(), r.URL.Path, q, &v); err != nil {
		log.Printf("volumes: %v", err)
		http.Error(w, `{"message":"the Docker call failed"}`, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// unusedVolumes asks for the sizes only some times in a day, because Docker reads each file for them.
func (g *agent) unusedVolumes(ctx context.Context, d *Docker) *unusedVolumes {
	list, err := d.UnusedVolumes(ctx)
	if err != nil {
		log.Printf("volumes: %v", err)
		return nil
	}
	unknown := func(v dockerVolume) bool { _, ok := g.state.Volumes[v.Name]; return !ok }
	if slices.ContainsFunc(list, unknown) && time.Since(time.Unix(g.state.VolumesAt, 0)) > volumeSizes {
		if sizes, err := d.VolumeSizes(ctx); err == nil {
			g.state.Volumes = sizes
		} else {
			log.Printf("sizes of the volumes: %v", err)
		}
		g.state.VolumesAt = now()
		if err := g.save(); err != nil {
			log.Printf("sizes of the volumes: %v", err)
		}
	}
	return sumVolumes(list, g.state.Volumes)
}

func sumVolumes(list []dockerVolume, sizes map[string]int64) *unusedVolumes {
	out := &unusedVolumes{Named: []volume{}}
	for _, v := range list {
		n, ok := sizes[v.Name]
		if v.Labels.Anonymous != nil {
			out.Anonymous, out.AnonymousSize = out.Anonymous+1, out.AnonymousSize+n
			continue
		}
		if !ok {
			n = -1
		}
		x := volume{Name: v.Name, Size: n}
		if t, err := time.Parse(time.RFC3339, v.CreatedAt); err == nil {
			x.Created = t.Unix()
		}
		if x.good() {
			out.Named = append(out.Named, x)
		}
	}
	slices.SortFunc(out.Named, func(a, b volume) int { return cmp.Or(cmp.Compare(b.Size, a.Size), cmp.Compare(a.Name, b.Name)) })
	out.Named = out.Named[:min(len(out.Named), maxVolumes)]
	return out
}

const maxDisk = 1 << 50

func (x volume) good() bool {
	return dockerName.MatchString(x.Name) && x.Size >= -1 && x.Size <= maxDisk
}

func (v *unusedVolumes) check() error {
	if v == nil {
		return nil
	}
	if v.Anonymous < 0 || v.Anonymous > 1e6 || v.AnonymousSize < 0 || v.AnonymousSize > maxDisk || len(v.Named) > maxVolumes {
		return errors.New("the volumes are not valid")
	}
	for _, x := range v.Named {
		if !x.good() {
			return errors.New("a volume is not valid")
		}
	}
	return nil
}

// volumeList returns the unused volumes of the hosts in the view.
func (a *App) volumeList(where string) (any, error) {
	hs, err := rows(a.db, "SELECT t.host_id FROM (SELECT id host_id,name FROM hosts WHERE state='active' UNION ALL SELECT 0,'') t WHERE 1=1"+where+" ORDER BY t.host_id>0,t.name")
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, h := range hs {
		id := h["host_id"].(int64)
		if v := a.readUpdates(id).Volumes; v != nil && v.Anonymous+len(v.Named) > 0 {
			out = append(out, map[string]any{"host_id": id, "volumes": v})
		}
	}
	return out, nil
}

// readUpdates returns nothing if the file is bad: this must not stop the page for the other hosts.
func (a *App) readUpdates(id int64) (u hostUpdates) {
	b, err := os.ReadFile(a.updatesFile(id))
	if err != nil {
		return u
	}
	if json.Unmarshal(b, &u) != nil || !a.ownFile(id, u.Token) {
		return hostUpdates{}
	}
	return u
}
