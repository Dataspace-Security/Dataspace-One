package api

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// My activity's "Why am I seeing this?" must not say "Blocks" while every
// device only monitors (M2): the page reads this word.
func TestFleetModeWord(t *testing.T) {
	cases := []struct {
		st   store.EnforcementCapability
		want string
	}{
		{store.EnforcementCapability{}, ""},
		{store.EnforcementCapability{Monitoring: 14}, "monitor"},
		{store.EnforcementCapability{InEnforce: 3}, "enforce"},
		{store.EnforcementCapability{InEnforce: 3, Monitoring: 11}, "mixed"},
	}
	for _, c := range cases {
		if got := fleetModeWord(c.st); got != c.want {
			t.Errorf("fleetModeWord(%+v) = %q, want %q", c.st, got, c.want)
		}
	}
}
