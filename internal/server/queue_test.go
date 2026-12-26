package server

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// The page must show the same order in which the scans run.
func TestQueueOrder(t *testing.T) {
	a, h := testApp(t)
	x := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	x("DELETE FROM scans")
	x("DELETE FROM targets")
	x("INSERT INTO hosts(id,name,hostname,token,ip,code_by,enrolled_at,accepted_at,scanned_at) VALUES(1,'a','a','t1','192.0.2.1','nico',1,1,20),(2,'b','b','t2','192.0.2.2','nico',1,1,10)")
	for i, v := range []struct {
		name, kind, trigger   string
		host, running, in_use int
	}{
		{"a1", "image", "schedule", 1, 1, 1}, {"a2", "image", "schedule", 1, 1, 1}, {"a3", "image", "schedule", 1, 1, 1}, {"b1", "image", "schedule", 2, 1, 1}, {"b2", "image", "schedule", 2, 1, 1},
		{"newer", "candidate", "new target", 0, 0, 0}, {"unused", "image", "schedule", 0, 0, 0}, {"used", "image", "schedule", 0, 1, 1}, {"now", "image", "manual", 1, 0, 0},
	} {
		x("INSERT INTO targets(id,kind,name,host_id,running,in_use,present,first_seen,last_seen) VALUES(?,?,?,?,?,?,1,1,1)", 100+i, v.kind, v.name, v.host, v.running, v.in_use)
		x("INSERT INTO scans(target_id,status,trigger,queued_at) VALUES(?,'queued',?,1)", 100+i, v.trigger)
	}
	w := call(h, "GET", "/api/scans?host=2", "")
	var page struct {
		Queued  int
		Queue   []struct{ Name string }
		History []any
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err, w.Body)
	}
	var shown, ran []string
	for _, s := range page.Queue {
		shown = append(shown, s.Name)
	}
	want := []string{"now", "used", "unused", "newer", "b1", "a1", "b2", "a2", "a3"}
	if !slices.Equal(shown, want) || page.Queued != len(want) || len(page.History) != 0 {
		t.Errorf("queue %v, %d waiting, %d in the history", shown, page.Queued, len(page.History))
	}
	// There is no Trivy in the test, so each scan fails immediately.
	for a.runNext(context.Background()) {
		var name string
		if err := a.db.QueryRow("SELECT t.name FROM scans s JOIN targets t ON t.id=s.target_id WHERE s.status<>'queued' AND s.trigger<>'seen'").Scan(&name); err != nil {
			t.Fatal(err)
		}
		x("UPDATE scans SET trigger='seen' WHERE status<>'queued'")
		ran = append(ran, name)
		time.Sleep(2 * time.Millisecond) // The hosts take turns by the time in milliseconds.
	}
	if !slices.Equal(ran, want) {
		t.Errorf("order of the scans: %v", ran)
	}
}
