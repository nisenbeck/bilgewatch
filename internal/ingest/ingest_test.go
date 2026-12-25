package ingest

import (
	"testing"
)

func TestSameAddress(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"192.0.2.1", "192.0.2.1", true}, {"192.0.2.1", "192.0.2.2", false}, {"2001:db8::1", "2001:db8::2", true}, {"2001:db8::1", "2001:db8:0:1::1", false}, {"192.0.2.1", "2001:db8::1", false}, {"192.0.2.1", "", false}} {
		if sameAddress(c.a, c.b) != c.want {
			t.Error(c)
		}
	}
}
