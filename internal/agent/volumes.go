package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"slices"
	"time"

	"bilgewatch/internal/common"
	"bilgewatch/internal/docker"
)

const (
	volumeSizes = 12 * time.Hour
)

// serveVolumes sends only the fields that this program knows. The paths and the options of the volumes stay in the proxy.
func serveVolumes(w http.ResponseWriter, r *http.Request, d *docker.Client, sizes bool) {
	q := r.URL.Query()
	if sizes {
		d, q = d.Slow(), url.Values{"type": {"volume"}}
	}
	var v struct{ Volumes []docker.ListedVolume }
	if err := d.Get(r.Context(), r.URL.Path, q, &v); err != nil {
		log.Printf("volumes: %v", err)
		http.Error(w, `{"message":"the Docker call failed"}`, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// unusedVolumes asks for the sizes only some times in a day, because Docker reads each file for them.
func (g *Agent) unusedVolumes(ctx context.Context, d *docker.Client) *docker.UnusedVolumes {
	list, err := d.UnusedVolumes(ctx)
	if err != nil {
		log.Printf("volumes: %v", err)
		return nil
	}
	unknown := func(v docker.ListedVolume) bool { _, ok := g.State.Volumes[v.Name]; return !ok }
	if slices.ContainsFunc(list, unknown) && time.Since(time.Unix(g.State.VolumesAt, 0)) > volumeSizes {
		if sizes, err := d.VolumeSizes(ctx); err == nil {
			g.State.Volumes = sizes
		} else {
			log.Printf("sizes of the volumes: %v", err)
		}
		g.State.VolumesAt = common.Now()
		if err := g.Save(); err != nil {
			log.Printf("sizes of the volumes: %v", err)
		}
	}
	return sumVolumes(list, g.State.Volumes)
}

func sumVolumes(list []docker.ListedVolume, sizes map[string]int64) *docker.UnusedVolumes {
	out := &docker.UnusedVolumes{Named: []docker.Volume{}}
	for _, v := range list {
		n, ok := sizes[v.Name]
		if v.Labels.Anonymous != nil {
			out.Anonymous, out.AnonymousSize = out.Anonymous+1, out.AnonymousSize+n
			continue
		}
		if !ok {
			n = -1
		}
		x := docker.Volume{Name: v.Name, Size: n}
		if t, err := time.Parse(time.RFC3339, v.CreatedAt); err == nil {
			x.Created = t.Unix()
		}
		if x.Good() {
			out.Named = append(out.Named, x)
		}
	}
	slices.SortFunc(out.Named, func(a, b docker.Volume) int { return cmp.Or(cmp.Compare(b.Size, a.Size), cmp.Compare(a.Name, b.Name)) })
	out.Named = out.Named[:min(len(out.Named), docker.MaxVolumes)]
	return out
}
