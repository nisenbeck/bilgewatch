package server

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func packedText(s string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, s)
	z.Close()
	return b.Bytes()
}

// A failure of one source must not stop the other one: a CVE with known attacks would not become urgent.
func TestThreatSourcesAreSeparate(t *testing.T) {
	a, _ := testApp(t)
	epss := ""
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-01-01"}]}`)
		case epss != "":
			w.Write(packedText(epss))
		default:
			w.WriteHeader(503)
		}
	}))
	defer s.Close()
	if _, err := a.db.Exec(`INSERT INTO rules(id,class,epss) VALUES('CVE-2026-0001','vuln',0.5);INSERT INTO epss VALUES('CVE-2026-0001',0.5)`); err != nil {
		t.Fatal(err)
	}
	check := func(kev int, score float64) {
		t.Helper()
		var k int
		var e float64
		if err := a.db.QueryRow("SELECT kev,epss FROM rules WHERE id='CVE-2026-0001'").Scan(&k, &e); err != nil || k != kev || e != score {
			t.Errorf("kev %d, epss %v, %v", k, e, err)
		}
	}
	if err := a.updateEPSS(t.Context(), s.URL+"/epss"); err == nil {
		t.Error("the source does not answer, but there is no error")
	}
	check(0, 0.5)
	if err := a.updateKEV(t.Context(), []string{s.URL + "/kev"}); err != nil {
		t.Fatal(err)
	}
	check(1, 0.5)
	epss = "#model\ncve,epss,percentile\nCVE-2026-0001,0.7,0.9\n"
	if err := a.updateEPSS(t.Context(), s.URL+"/epss"); err != nil {
		t.Fatal(err)
	}
	check(1, 0.7)
	epss = "cve,epss\nCVE-2026-0001,NaN\n"
	if err := a.updateEPSS(t.Context(), s.URL+"/epss"); err == nil {
		t.Error("a score that is not a number is in the list")
	}
	check(1, 0.7)
}

func TestEPSSLimits(t *testing.T) {
	list := "cve,epss\n" + strings.Repeat("CVE-2026-0001,0.1\n", 100)
	size := int64(len(list))
	if l, err := parseEPSS(bytes.NewReader(packedText(list)), size, 100); err != nil || len(l) != 100 {
		t.Error(len(l), err)
	}
	if _, err := parseEPSS(bytes.NewReader(packedText(list)), size-1, 100); !errors.Is(err, errEPSSLarge) {
		t.Error("too many bytes:", err)
	}
	if _, err := parseEPSS(bytes.NewReader(packedText(list)), size, 99); !errors.Is(err, errEPSSLarge) {
		t.Error("too many lines:", err)
	}
	for _, bad := range []string{"CVE-2026-0001,2\n", "CVE-2026-0001,-1\n", "x,0.1\n"} {
		if _, err := parseEPSS(bytes.NewReader(packedText(bad)), size, 100); err == nil {
			t.Errorf("%q is valid", bad)
		}
	}
}
