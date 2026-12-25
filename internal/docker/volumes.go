package docker

import (
	"context"
	"errors"
	"net/url"
	"time"
)

// Volumes without a container stay on the disk until somebody deletes them. Many images make a volume without a
// name, and each new test container leaves one more.

type ListedVolume struct {
	Name, CreatedAt string
	Labels          struct {
		Anonymous *string `json:"com.docker.volume.anonymous"`
	}
	UsageData *struct{ Size int64 }
}

type UnusedVolumes struct {
	Anonymous     int      `json:"anonymous"` // Docker made the name.
	AnonymousSize int64    `json:"anonymous_size"`
	Named         []Volume `json:"named"`
}

type Volume struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"` // -1: not known yet
	Created int64  `json:"created"`
}

const (
	MaxVolumes = 500 // With a name
)

const (
	sizeTimeout = 3 * time.Minute
)

// slow returns a client for calls that read the disk.
func (d *Client) Slow() *Client {
	cl := *d.HTTP
	cl.Timeout = sizeTimeout
	return &Client{d.Base, &cl}
}

// UnusedVolumes lists the volumes without a container. This is a fast call, but it has no sizes.
func (d *Client) UnusedVolumes(ctx context.Context) ([]ListedVolume, error) {
	var out struct{ Volumes []ListedVolume }
	err := d.Get(ctx, "/volumes", url.Values{"filters": {`{"dangling":["true"]}`}}, &out)
	return out.Volumes, err
}

// VolumeSizes reads all volumes from the disk.
func (d *Client) VolumeSizes(ctx context.Context) (map[string]int64, error) {
	var out struct{ Volumes []ListedVolume }
	if err := d.Slow().Get(ctx, "/system/df", url.Values{"type": {"volume"}}, &out); err != nil {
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

const maxDisk = 1 << 50

func (x Volume) Good() bool {
	return ValidName.MatchString(x.Name) && x.Size >= -1 && x.Size <= maxDisk
}

func (v *UnusedVolumes) Check() error {
	if v == nil {
		return nil
	}
	if v.Anonymous < 0 || v.Anonymous > 1e6 || v.AnonymousSize < 0 || v.AnonymousSize > maxDisk || len(v.Named) > MaxVolumes {
		return errors.New("the volumes are not valid")
	}
	for _, x := range v.Named {
		if !x.Good() {
			return errors.New("a volume is not valid")
		}
	}
	return nil
}
