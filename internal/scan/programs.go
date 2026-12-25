package scan

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
)

// The OS catalogers are necessary: Syft uses them to drop programs that belong to a package.
var SyftCatalogers = "dpkg-db-cataloger,apk-db-cataloger,rpm-db-cataloger,binary-classifier-cataloger,php-interpreter-cataloger"

type SyftArtifact struct {
	Name, Version, Type string
	Locations           []struct {
		Path    string `json:"path"`
		LayerID string `json:"layerID"`
	}
}

func (p SyftArtifact) Path() string {
	if len(p.Locations) == 0 {
		return ""
	}
	return p.Locations[0].Path
}

func (p SyftArtifact) Layer() rLayer {
	if len(p.Locations) == 0 {
		return rLayer{}
	}
	return rLayer{p.Locations[0].LayerID}
}

// KeepBinaries copies an SBOM, but only with the programs that have no package.
// If imageID is set, the SBOM must be from this image.
func KeepBinaries(src, dst, imageID string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	var from struct {
		Metadata struct {
			ImageID string `json:"imageID"`
		} `json:"metadata"`
	}
	if imageID != "" {
		if err := json.Unmarshal(doc["source"], &from); err != nil {
			return err
		}
		if from.Metadata.ImageID != imageID {
			return errors.New("the registry sent a different image during the scan. Scan the image again")
		}
	}
	var all []json.RawMessage
	if err := json.Unmarshal(doc["artifacts"], &all); err != nil {
		return err
	}
	keep := []json.RawMessage{}
	for _, x := range all {
		var p SyftArtifact
		if err := json.Unmarshal(x, &p); err != nil {
			return err
		}
		if p.Type == "binary" && p.Version != "" {
			keep = append(keep, x)
		}
	}
	// The configuration of the image has environment variables and build arguments, and nobody needs it here.
	var source map[string]json.RawMessage
	if err := json.Unmarshal(doc["source"], &source); err != nil {
		return err
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(source["metadata"], &meta) == nil {
		for k := range meta {
			if !slices.Contains([]string{"userInput", "imageID", "manifestDigest", "mediaType", "tags", "imageSize", "layers", "repoDigests", "architecture", "os"}, k) {
				delete(meta, k)
			}
		}
		source["metadata"], _ = json.Marshal(meta)
	}
	doc["source"], _ = json.Marshal(source)
	delete(doc, "descriptor") // The settings of Syft
	doc["artifacts"], _ = json.Marshal(keep)
	doc["artifactRelationships"], doc["files"] = json.RawMessage("[]"), json.RawMessage("[]")
	if b, err = json.Marshal(doc); err != nil {
		return err
	}
	if err := os.WriteFile(dst+".part", b, 0o600); err != nil {
		return err
	}
	return os.Rename(dst+".part", dst)
}

type RawObject = map[string]json.RawMessage

// Decode reads one field of an object. A missing field is not an error.
func Decode(o RawObject, key string, v any) error {
	if o[key] == nil {
		return nil
	}
	return json.Unmarshal(o[key], v)
}

// Encode writes one field of an object.
func Encode(o RawObject, key string, v any) (err error) {
	o[key], err = json.Marshal(v)
	return err
}
