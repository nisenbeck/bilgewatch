package scan

import (
	"encoding/json"
	"fmt"
	"io"
)

// Reports can have hundreds of MB. For this reason the parser reads
// packages and vulnerabilities one by one and keeps only the necessary fields.

type rLayer struct{ DiffID string }

type Package struct {
	ID, Name, Version, Release, SrcName, FilePath string
	Epoch                                         int
	Licenses                                      []string
	Layer                                         rLayer
	Repository                                    struct{ Class string } // "third-party" if the package is not from the distribution.
}

type Vuln struct {
	VulnerabilityID, PkgID, PkgName, PkgPath, InstalledVersion, FixedVersion, Status string
	Severity, Title, Description, PrimaryURL, PublishedDate                          string
	References, CweIDs                                                               []string
	CVSS                                                                             map[string]CVSSScore
	Layer                                                                            rLayer
	Vendor                                                                           bool `json:"-"` // The server sets it for a CVE from the data of a maker.
}

type CVSSScore struct {
	V2Score, V3Score, V40Score float64
	V3Vector, V40Vector        string
}

type Secret struct {
	RuleID, Severity, Title, Category, Match string
	StartLine, EndLine                       int
	Layer                                    rLayer
}

type Misconf struct {
	ID, Title, Description, Message, Resolution, Severity, PrimaryURL, Status string
	References                                                                []string
	CauseMetadata                                                             struct{ StartLine, EndLine int }
}

type Result struct {
	Target, Class, Type string
	Packages            []Package
	Vulns               []Vuln
	Secrets             []Secret
	Misconfs            []Misconf
}

type Metadata struct {
	Size int64
	OS   struct {
		Family, Name string
		EOSL         bool
	}
	ImageID     string
	DiffIDs     []string
	RepoDigests []string
	Layers      []struct {
		Size   int64
		DiffID string
	}
	ImageConfig struct {
		Created string `json:"created"`
		History []struct {
			Created   string `json:"created"`
			CreatedBy string `json:"created_by"`
			Empty     bool   `json:"empty_layer"`
		} `json:"history"`
	}
}

type Report struct {
	Metadata Metadata
	Results  []Result
}

func eachField(d *json.Decoder, f func(key string) error) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('{') {
		return fmt.Errorf("report: object expected, got %v", t)
	}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return err
		}
		if err := f(k.(string)); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func eachItem(d *json.Decoder, f func() error) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('[') {
		return fmt.Errorf("report: array expected, got %v", t)
	}
	for d.More() {
		if err := f(); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func appendItem[T any](d *json.Decoder, list *[]T) error {
	return eachItem(d, func() error {
		var v T
		if err := d.Decode(&v); err != nil {
			return err
		}
		*list = append(*list, v)
		return nil
	})
}

func skip(d *json.Decoder) error { var x json.RawMessage; return d.Decode(&x) }

func ParseReport(r io.Reader) (*Report, error) {
	rep, d := &Report{}, json.NewDecoder(r)
	err := eachField(d, func(k string) error {
		switch k {
		case "Metadata":
			return d.Decode(&rep.Metadata)
		case "Results":
			return eachItem(d, func() error {
				var res Result
				err := eachField(d, func(k string) error {
					switch k {
					case "Target":
						return d.Decode(&res.Target)
					case "Class":
						return d.Decode(&res.Class)
					case "Type":
						return d.Decode(&res.Type)
					case "Packages":
						return appendItem(d, &res.Packages)
					case "Vulnerabilities":
						return appendItem(d, &res.Vulns)
					case "Secrets":
						return appendItem(d, &res.Secrets)
					case "Misconfigurations":
						return appendItem(d, &res.Misconfs)
					}
					return skip(d)
				})
				rep.Results = append(rep.Results, res)
				return err
			})
		}
		return skip(d)
	})
	return rep, err
}

func (p Package) FullVersion() string {
	v := p.Version
	if p.Release != "" {
		v += "-" + p.Release
	}
	if p.Epoch > 0 {
		v = fmt.Sprintf("%d:%s", p.Epoch, v)
	}
	return v
}
