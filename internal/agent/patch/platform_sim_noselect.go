//go:build !dssone_sim

package agent

import "errors"

// errSimNotBuilt: P12, agent.json named the simulator but this binary was
// not built with it. The Sim type is never referenced from a production
// build, so the linker leaves it out.
var errSimNotBuilt = errors.New("the simulator platform is not part of this build; it exists only in builds made with -tags dssone_sim")

func simPlatform(*State, string) (Platform, error) { return nil, errSimNotBuilt }
