package scan

import (
	"strings"
	"testing"
)

func TestHideValues(t *testing.T) {
	for in, want := range map[string]string{
		"/bin/sh -c #(nop)  ENV A=geheim B=geheim":             "/bin/sh -c #(nop)  ENV A=***",
		"ENV DB_PASSWORD=geheim PLAIN=geheim":                  "ENV DB_PASSWORD=***",
		"LABEL a.b=geheim c=geheim":                            "LABEL a.b=***",
		"ENV KEY geheim":                                       "ENV KEY=***",
		"|2 A=geheim B=geheim /bin/sh -c apk add curl":         "|2 *** /bin/sh -c apk add curl",
		"RUN |1 A=geheim x /bin/sh -c make # buildkit":         "RUN |1 *** /bin/sh -c make # buildkit",
		"RUN curl -u me:geheim https://a:geheim@b.example/x":   "RUN curl -u me:*** https://***@b.example/x",
		"RUN x --token geheim --password=geheim":               "RUN x --token *** --password=***",
		`RUN curl -H "Authorization: Bearer geheim" https://x`: `RUN curl -H "Authorization: Bearer ***" https://x`,
		`RUN DB_PASS="ge heim" AWS_ACCESS_KEY_ID=geheim run`:   `RUN DB_PASS=*** AWS_ACCESS_KEY_ID=*** run`,
		"RUN useradd -u 1000 --user-group x && su --user x":    "RUN useradd -u 1000 --user-group x && su --user x",
		"COPY file:abc in /app":                                "COPY file:abc in /app",
	} {
		got := HideValues(in)
		if want != "" && got != want || strings.Contains(got, "heim") {
			t.Errorf("%q: %q", in, got)
		}
	}
}
