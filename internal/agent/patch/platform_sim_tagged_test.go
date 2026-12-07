//go:build dssone_sim

package agent

import "testing"

// P12: a lab build (-tags dssone_sim) can still select the simulator.
func TestLabBuildSelectsSim(t *testing.T) {
	p, err := PlatformFor(&State{Platform: "sim"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.(*Sim); !ok {
		t.Fatalf("PlatformFor(sim) = %T", p)
	}
}
