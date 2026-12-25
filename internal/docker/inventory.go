package docker

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
)

type dockerImage struct {
	ID       string `json:"Id"`
	Created  int64
	RepoTags []string
	Size     int64
	Labels   composeLabels
}

type ImageInspect struct {
	RepoDigests []string
	Created     string
	Metadata    struct{ LastTagTime string }
}

type ListedContainer struct {
	ID             string `json:"Id"`
	Names          []string
	Image, ImageID string
	State          string
	Labels         composeLabels // Of all labels, only these pass the socket proxy.
}

type composeLabels struct {
	Project string `json:"com.docker.compose.project"`
	Service string `json:"com.docker.compose.service"`
	Workdir string `json:"com.docker.compose.project.working_dir"`
}

// compose returns the labels only if Compose made the container. A container also gets the labels
// of its image. These can come from a build on a different computer, or from an attacker who wants
// a command to run in a directory of his choice.
func (c ListedContainer) compose(image composeLabels) composeLabels {
	if c.Labels.Workdir == "" || c.Labels.Workdir == image.Workdir {
		return composeLabels{}
	}
	return c.Labels
}

type ContainerRef struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Exposed bool   `json:"exposed"`
}

type ContainerInfo struct {
	Name, Hash, ImageName string
	Running, Exposed      bool

	Project, Service, Workdir string
	// Wanted is the image name if this name now points to a different image:
	// somebody pulled or built it, but the container still uses the old one.
	Wanted  string
	Inspect Container

	Programs *Programs `json:",omitempty"` // Empty if the agent did not look into the container.
}

type Inventory struct {
	Images     []Image
	Containers []ContainerInfo
	// Images without a tag and without a container. They are often old builds.
	Dangling     int
	DanglingSize int64
	Volumes      *UnusedVolumes `json:",omitempty"` // Empty if the agent is too old, or if Docker does not tell it.
}

type Image struct {
	Name, ImageID string
	Created, Size int64
	Containers    []ContainerRef
	Info          ImageInspect // Only in the report of an agent.
}

func (d *Client) Inventory(ctx context.Context) (*Inventory, error) {
	var imgs []dockerImage
	var cons []ListedContainer
	if err := d.Get(ctx, "/images/json", nil, &imgs); err != nil {
		return nil, err
	}
	if err := d.Get(ctx, "/containers/json", url.Values{"all": {"1"}}, &cons); err != nil {
		return nil, err
	}
	exposed, imageLabels := map[string]bool{}, map[string]composeLabels{}
	for _, im := range imgs {
		imageLabels[im.ID] = im.Labels
	}
	inv, wanted := &Inventory{}, make([]string, 0, len(cons))
	var kept []ListedContainer
	for _, c := range cons {
		x, err := d.Inspect(ctx, c.ID)
		if errors.Is(err, ErrNotFound) {
			continue // The container stopped and was removed after the list call.
		} else if err != nil {
			return nil, err // An incomplete list would mark containers as removed.
		}
		exposed[c.ID] = len(x.PublicPorts()) > 0 || x.HostConfig.NetworkMode == "host"
		var l composeLabels
		if im, ok := imageLabels[c.ImageID]; ok { // Without the image, nobody can tell who set the labels.
			l = c.compose(im)
		}
		inv.Containers = append(inv.Containers, ContainerInfo{Name: c.name(), Hash: x.Hash(), ImageName: c.Image, Running: c.State == "running", Exposed: exposed[c.ID],
			Project: l.Project, Service: l.Service, Workdir: l.Workdir, Inspect: x})
		kept, wanted = append(kept, c), append(wanted, x.Config.Image)
	}
	for _, im := range imgs {
		if !slices.ContainsFunc(im.RepoTags, func(t string) bool { return t != "" && t != "<none>:<none>" }) &&
			!slices.ContainsFunc(cons, func(c ListedContainer) bool { return c.ImageID == im.ID }) {
			inv.Dangling++
			inv.DanglingSize += im.Size
		}
	}
	inv.Images = buildInventory(imgs, cons, exposed)
	for i, c := range kept {
		inv.Containers[i].connect(c, wanted[i], inv.Images)
	}
	return inv, nil
}

// connect finds the image that the container uses, and tells if its name now points to a newer image.
func (t *ContainerInfo) connect(c ListedContainer, wanted string, imgs []Image) {
	// The names "redis:7" and "docker.io/library/redis:7" are the same image.
	same := func(name string) bool { return !strings.Contains(wanted, "@") && ParseName(name) == ParseName(wanted) }
	found := false
	for _, im := range imgs {
		if im.ImageID == c.ImageID {
			if !found || same(im.Name) {
				t.ImageName, found = im.Name, true
			}
		} else if same(im.Name) && (t.Running || t.Project != "") {
			t.Wanted = im.Name // An old stopped container without a project is not interesting.
		}
	}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	return id[:min(12, len(id))]
}

// withTag adds ":latest" to a reference that has no tag.
func WithTag(ref string) string {
	if strings.Contains(ref, "@") || strings.Contains(ref[strings.LastIndex(ref, "/")+1:], ":") {
		return ref
	}
	return ref + ":latest"
}

func (c ListedContainer) name() string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return shortID(c.ID)
}

func buildInventory(imgs []dockerImage, cons []ListedContainer, exposed map[string]bool) []Image {
	byImage := map[string][]ListedContainer{}
	for _, c := range cons {
		byImage[c.ImageID] = append(byImage[c.ImageID], c)
	}
	var out []Image
	for _, im := range imgs {
		var tags []string
		for _, t := range im.RepoTags {
			if t != "" && t != "<none>:<none>" {
				tags = append(tags, t)
			}
		}
		used := byImage[im.ID]
		if len(tags) == 0 {
			// Dangling images are only relevant when a container uses them.
			if len(used) == 0 {
				continue
			}
			tags = []string{"untagged:" + shortID(im.ID)}
		}
		start := len(out)
		for _, t := range tags {
			out = append(out, Image{Name: t, ImageID: im.ID, Created: im.Created, Size: im.Size, Containers: []ContainerRef{}})
		}
		for _, c := range used {
			ref, exact := ContainerRef{c.name(), c.State, exposed[c.ID]}, false
			for i := start; i < len(out); i++ {
				if out[i].Name == WithTag(c.Image) {
					out[i].Containers, exact = append(out[i].Containers, ref), true
				}
			}
			for i := start; i < len(out) && !exact; i++ {
				out[i].Containers = append(out[i].Containers, ref)
			}
		}
	}
	return out
}

const Hub = "docker.io"

type ImageName struct{ Host, Repo, Tag string }

// ParseName splits a reference like Docker does: the first part is a host if it has a dot or a port.
func ParseName(ref string) ImageName {
	ref, _, _ = strings.Cut(ref, "@")
	n := ImageName{Host: Hub, Tag: "latest"}
	if first, rest, ok := strings.Cut(ref, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		n.Host, ref = first, rest
	}
	if i := strings.LastIndex(ref, ":"); i >= 0 {
		ref, n.Tag = ref[:i], ref[i+1:]
	}
	if n.Host == "index.docker.io" {
		n.Host = Hub
	}
	if n.Host == Hub && !strings.Contains(ref, "/") {
		ref = "library/" + ref
	}
	n.Repo = ref
	return n
}
