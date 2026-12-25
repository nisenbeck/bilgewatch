package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"bilgewatch/internal/common"
)

const (
	MaxChanged = 200 // Files in one result
)

const (
	maxLooked = 5000 // Files in a container that the proxy examines
)

// CleanPath keeps a strange name visible. If the server refused it, an attacker could hide with such a name.
func CleanPath(s string) string {
	return common.CutText(strings.ToValidUTF8(common.ControlChar.ReplaceAllString(s, "?"), "?"), 300)
}

// ---- Programs in containers ----

type Programs struct {
	List []Program `json:"list"`
	More bool      `json:"more,omitempty"` // The container has too many changes to examine all.
}

type Program struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Changed bool   `json:"changed,omitempty"` // The image has a file with this name, but a different one.
}

type fileChange struct {
	Path string
	Kind int // 0: changed, 1: added, 2: deleted
}

type fileChanges []fileChange

const maxChanges = 200000

var errManyChanges = errors.New("the container has too many changed files")

// read stops at the limit. A container could make millions of files to fill the memory of the proxy.
func (l *fileChanges) read(r io.Reader) error {
	part := &io.LimitedReader{R: r, N: 100 << 20}
	d := json.NewDecoder(part)
	t, err := d.Token()
	if t == nil && err == nil { // Docker sends "null" if there are no changes.
		return nil
	}
	for err == nil && d.More() {
		var x fileChange
		if len(*l) >= maxChanges {
			return errManyChanges
		}
		if err = d.Decode(&x); err == nil {
			*l = append(*l, x)
		}
	}
	if err != nil && part.N <= 0 {
		return errManyChanges
	}
	return err // Also if Docker stops in the middle.
}

func (d *Client) NewPrograms(ctx context.Context, id string) (*Programs, error) {
	c, err := d.Inspect(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &Programs{List: []Program{}}
	changes := fileChanges{}
	if err := d.Get(ctx, "/containers/"+id+"/changes", nil, &changes); errors.Is(err, errManyChanges) {
		out.More = true
	} else if err != nil {
		return nil, err
	}
	folders := map[string]bool{}
	for _, x := range changes {
		folders[path.Dir(x.Path)] = true
	}
	n := 0
	for _, x := range changes {
		// Docker makes an empty file for each mounted file, but the call for its data gives the mounted one.
		if x.Kind == 2 || folders[x.Path] || slices.ContainsFunc(c.Mounts, func(m ContainerMount) bool {
			return x.Path == m.Destination || strings.HasPrefix(x.Path, strings.TrimSuffix(m.Destination, "/")+"/")
		}) {
			continue
		}
		if strings.ContainsRune(x.Path, utf8.RuneError) {
			out.More = true // The name is not valid UTF-8. JSON changes it, so nobody can ask Docker for this file.
			continue
		}
		if n++; n > maxLooked || len(out.List) >= MaxChanged {
			out.More = true
			break
		}
		mode, size, err := d.stat(ctx, id, x.Path)
		if errors.Is(err, ErrNotFound) {
			continue // The container deleted it after the first call.
		} else if err != nil {
			return nil, err
		}
		if mode.IsRegular() && mode&0o111 != 0 {
			out.List = append(out.List, Program{CleanPath(x.Path), size, x.Kind == 0})
		}
	}
	slices.SortFunc(out.List, func(a, b Program) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// stat asks only for the mode and the size. The method GET would send the file.
func (d *Client) stat(ctx context.Context, id, name string) (mode os.FileMode, size int64, err error) {
	req, err := http.NewRequestWithContext(ctx, "HEAD", d.Base+"/containers/"+id+"/archive?"+url.Values{"path": {name}}.Encode(), nil)
	if err != nil {
		return 0, 0, err
	}
	r, err := d.HTTP.Do(req)
	if err != nil {
		return 0, 0, err
	}
	r.Body.Close()
	if r.StatusCode == 404 {
		return 0, 0, ErrNotFound
	}
	if r.StatusCode != 200 {
		return 0, 0, errors.New("docker API archive: " + r.Status)
	}
	b, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Docker-Container-Path-Stat"))
	var st struct {
		Size int64       `json:"size"`
		Mode os.FileMode `json:"mode"`
	}
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	return st.Mode, st.Size, err
}

func (p *Programs) Check() error {
	if p == nil {
		return nil
	}
	if len(p.List) > MaxChanged {
		return errors.New("too many programs in a container")
	}
	for _, x := range p.List {
		if !common.GoodDir(x.Path) || x.Path[0] != '/' || x.Size < 0 {
			return errors.New("a program in a container is not valid")
		}
	}
	return nil
}
