//go:build !dssone_sim

package agent

import (
	"errors"
	"testing"
)

// P12: a production build refuses "sim" in agent.json whatever the
// environment says.
func TestProductionBuildRefusesSim(t *testing.T) {
	t.Setenv("DSSONE_ALLOW_SIM", "1")
	p, err := PlatformFor(&State{Platform: "sim"}, t.TempDir())
	if p != nil || !errors.Is(err, errSimNotBuilt) {
		t.Fatalf("PlatformFor(sim) = %v, %v; want errSimNotBuilt", p, err)
	}
}
