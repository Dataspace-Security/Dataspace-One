package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/release"
)

func TestFilterFleetReleases(t *testing.T) {
	now := time.Now()
	in := []release.Release{
		{ID: "1", Type: release.TypePolicy, Status: release.StatusRolling, StartedAt: now},
		{ID: "2", Type: release.TypeAgent, Status: release.StatusPaused, StartedAt: now},
		{ID: "3", Type: release.TypePatch, Status: release.StatusComplete, StartedAt: now},
	}
	ids := func(rs []release.Release) string {
		s := ""
		for _, r := range rs {
			s += r.ID
		}
		return s
	}
	cases := []struct{ query, want string }{
		{"", "123"},
		{"type=agent", "2"},
		{"type=policy,patch", "13"},
		{"status=paused,complete", "23"},
		{"active=1", "12"},
		{"type=patch&active=1", ""},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.query)
		if got := ids(filterFleetReleases(in, q)); got != c.want {
			t.Errorf("%q = %q, want %q", c.query, got, c.want)
		}
	}
}

func TestFleetReleaseIDNeverClashesAcrossTypes(t *testing.T) {
	a := release.Release{Type: release.TypePolicy, ID: "x"}
	b := release.Release{Type: release.TypeAgent, ID: "x"}
	if fleetReleaseID(a) == fleetReleaseID(b) {
		t.Error("ids of different types must differ")
	}
}

func TestSplitFleetReleaseID(t *testing.T) {
	typ, id, ok := splitFleetReleaseID("patch:DEP-7")
	if !ok || typ != release.TypePatch || id != "DEP-7" {
		t.Errorf("got %q %q %v", typ, id, ok)
	}
	// An engine id may itself contain a colon; only the first splits.
	if _, id, ok := splitFleetReleaseID("agent:a:b"); !ok || id != "a:b" {
		t.Errorf("got %q %v", id, ok)
	}
	for _, bad := range []string{"", "policy", "policy:", "nope:1", ":1"} {
		if _, _, ok := splitFleetReleaseID(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestFleetReleaseActionRefusals(t *testing.T) {
	s := &Server{}
	call := func(id, action string) int {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.SetPathValue("id", id)
		r.SetPathValue("action", action)
		w := httptest.NewRecorder()
		s.handleFleetReleaseAction(w, r)
		return w.Code
	}
	if got := call("bogus", "pause"); got != http.StatusNotFound {
		t.Errorf("a malformed id is 404, got %d", got)
	}
	if got := call("policy:1", "explode"); got != http.StatusBadRequest {
		t.Errorf("an unknown action is 400, got %d", got)
	}
	if got := call("agent:1", "pause"); got != http.StatusConflict {
		t.Errorf("an agent update has no pause: want 409, got %d", got)
	}
	if got := call("patch:DEP-1", "rollback"); got != http.StatusConflict {
		t.Errorf("a patch has no release rollback: want 409, got %d", got)
	}
}
