package scan

import (
	"os"
	"strings"
	"testing"
)

func TestKeepBinaries(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(d+"/in", []byte(`{"schema":{"version":"16"},"artifacts":[{"name":"bash","type":"deb","version":"5"},{"name":"php-cli","type":"binary","version":"8.4.1","x":1}],"artifactRelationships":[{"a":1}],"files":[1],"source":{"type":"image","metadata":{"imageID":"x","config":"PASSWORD=geheim","labels":{"a":"geheim"}}},"descriptor":{"name":"syft"}}`), 0o600)
	if err := KeepBinaries(d+"/in", d+"/out", ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(d + "/out")
	if s := string(b); strings.Contains(s, "bash") || strings.Contains(s, "geheim") || !strings.Contains(s, `"imageID":"x"`) || !strings.Contains(s, `"x":1`) || !strings.Contains(s, `"schema"`) {
		t.Error(s)
	}
}

func TestHideSecrets(t *testing.T) {
	got := HideSecrets(`RUN |2 NPM_TOKEN=abc V=1.2 /bin/sh -c x ENV DB_PASSWORD="a b" PATH=/bin`)
	if got != `RUN |2 NPM_TOKEN=*** V=1.2 /bin/sh -c x ENV DB_PASSWORD=*** PATH=/bin` {
		t.Error(got)
	}
}
