package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TYFSADIK/daru/internal/auth"
)

// queriesSince returns the recorded queries after the first `before` that
// contain the given text.
func (f *fakeCH) queriesSince(before int, contains string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, q := range f.queries[before:] {
		if strings.Contains(q, contains) {
			out = append(out, q)
		}
	}
	return out
}

func (f *fakeCH) queryCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

func TestOverviewRequiresLogin(t *testing.T) {
	h := newTestServer(t, newFakeCH(), nil)
	if rec := doJSON(h, "GET", "/api/overview", "", nil); rec.Code != 401 {
		t.Fatalf("anonymous overview: got %d, want 401", rec.Code)
	}
}

func TestOverviewRejectsUnknownRange(t *testing.T) {
	f := newFakeCH()
	f.addUser("alice", auth.RoleUser, "main", "tok-alice")
	h := newTestServer(t, f, nil)
	if rec := doJSON(h, "GET", "/api/overview?range=99y", "tok-alice", nil); rec.Code != 400 {
		t.Fatalf("bad range: got %d, want 400", rec.Code)
	}
}

func TestOverviewEnforcesIndexACL(t *testing.T) {
	f := newFakeCH()
	f.addUser("alice", auth.RoleUser, "main", "tok-alice")
	h := newTestServer(t, f, nil)

	before := f.queryCount()
	rec := doJSON(h, "GET", "/api/overview?range=7d", "tok-alice", nil)
	if rec.Code != 200 {
		t.Fatalf("alice overview: %d %s", rec.Code, rec.Body)
	}
	evq := f.queriesSince(before, "FROM events")
	if len(evq) == 0 {
		t.Fatal("overview issued no events queries")
	}
	for _, q := range evq {
		if !strings.Contains(q, `"index" IN ('main')`) {
			t.Errorf("events query not limited to main: %s", q)
		}
		if strings.Contains(q, "'secret'") || strings.Contains(q, "'web'") {
			t.Errorf("events query names an index alice cannot read: %s", q)
		}
	}
	// A non-admin never triggers the system or audit queries, and gets no
	// process or admin sections back.
	if q := f.queriesSince(before, "system.parts"); len(q) > 0 {
		t.Errorf("non-admin overview queried system tables: %v", q)
	}
	if q := f.queriesSince(before, "FROM audit_log"); len(q) > 0 {
		t.Errorf("non-admin overview queried the audit log: %v", q)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["process"]; ok {
		t.Error("non-admin overview includes process info")
	}
	var ov struct {
		Range  string          `json:"range"`
		System json.RawMessage `json:"system"`
		Auth   json.RawMessage `json:"auth"`
	}
	_ = json.Unmarshal(got["overview"], &ov)
	if ov.Range != "7d" {
		t.Errorf("range = %q, want 7d", ov.Range)
	}
	if len(ov.System) > 0 || len(ov.Auth) > 0 {
		t.Errorf("non-admin overview includes admin sections: system=%s auth=%s", ov.System, ov.Auth)
	}
}

func TestOverviewNoIndexAccess(t *testing.T) {
	f := newFakeCH()
	f.addUser("bob", auth.RoleUser, "", "tok-bob")
	h := newTestServer(t, f, nil)

	before := f.queryCount()
	rec := doJSON(h, "GET", "/api/overview", "tok-bob", nil)
	if rec.Code != 200 {
		t.Fatalf("bob overview: %d %s", rec.Code, rec.Body)
	}
	if q := f.queriesSince(before, "FROM events"); len(q) > 0 {
		t.Errorf("a user with no index access reached the events table: %v", q)
	}
	var got struct {
		Overview struct {
			Events struct {
				NoAccess bool `json:"no_access"`
			} `json:"events"`
		} `json:"overview"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if !got.Overview.Events.NoAccess {
		t.Error("events.no_access should be true for a user with no indexes")
	}
}

func TestOverviewAdminSections(t *testing.T) {
	f := newFakeCH()
	f.addUser("root", auth.RoleAdmin, "", "tok-root")
	h := newTestServer(t, f, func(s *Server) { s.Version = "9.9.9" })

	before := f.queryCount()
	rec := doJSON(h, "GET", "/api/overview?range=24h", "tok-root", nil)
	if rec.Code != 200 {
		t.Fatalf("admin overview: %d %s", rec.Code, rec.Body)
	}
	// Admins read every index: no index filter at all.
	for _, q := range f.queriesSince(before, "FROM events") {
		if strings.Contains(q, `"index" IN`) {
			t.Errorf("admin events query is index filtered: %s", q)
		}
	}
	if len(f.queriesSince(before, "system.parts")) == 0 {
		t.Error("admin overview did not load storage figures")
	}
	if len(f.queriesSince(before, "FROM audit_log")) == 0 {
		t.Error("admin overview did not load sign in activity")
	}
	var got struct {
		Process  map[string]any `json:"process"`
		Overview struct {
			Events struct {
				Timeline []struct {
					Time string `json:"time"`
				} `json:"timeline"`
			} `json:"events"`
		} `json:"overview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Process["version"] != "9.9.9" {
		t.Errorf("process version = %v, want 9.9.9", got.Process["version"])
	}
	// 24h at one hour buckets: 24 or 25 buckets depending on alignment.
	if n := len(got.Overview.Events.Timeline); n < 24 || n > 25 {
		t.Errorf("timeline has %d buckets, want 24 or 25", n)
	}
}
