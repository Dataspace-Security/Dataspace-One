//go:build dssone_sim

package agent

import "path/filepath"

// simPlatform builds the simulator for a lab or CI build (-tags dssone_sim).
// P12: production builds compile platform_sim_noselect.go instead.
func simPlatform(s *State, dir string) (Platform, error) {
	cfg := SimConfig{}
	if s.Sim != nil {
		cfg = *s.Sim
	}
	return NewSim(cfg, filepath.Join(dir, "sim-state.json")), nil
}
