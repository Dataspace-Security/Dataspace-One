package api

import (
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
