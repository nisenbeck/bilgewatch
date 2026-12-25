package docker

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileChanges(t *testing.T) {
	var l fileChanges
	if err := l.read(strings.NewReader("null")); err != nil || len(l) != 0 {
		t.Error(l, err)
	}
	if err := l.read(strings.NewReader(`[{"Path":"/a","Kind":1},{"Path":"/b`)); err == nil || errors.Is(err, errManyChanges) {
		t.Error(l, err)
	}
	l = nil
	many := io.MultiReader(strings.NewReader("["), strings.NewReader(strings.Repeat(`{"Path":"/a","Kind":1},`, maxChanges+1)), strings.NewReader(`{}]`))
	if err := l.read(many); !errors.Is(err, errManyChanges) || len(l) != maxChanges {
		t.Error(len(l), err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/changes") {
			io.WriteString(w, "[{\"Path\":\"/tmp/\xff\",\"Kind\":1}]")
			return
		}
		io.WriteString(w, `{"Id":"c1"}`)
	}))
	defer srv.Close()
	if x, err := New("tcp://"+srv.Listener.Addr().String()).NewPrograms(t.Context(), "c1"); err != nil || !x.More {
		t.Error("a program with a strange name is invisible", x, err)
	}
}
