//go:build !windows

package verdict

import "net"

// PipeName has no meaning off Windows; it is declared so callers compile.
const PipeName = ""

// Listen reports that there is nothing to listen for.
//
// Windows is the M1 and M2 target and the only platform with a shim. The agent
// treats this as "run without enforcement" rather than as a failure, so a
// developer on macOS gets a working monitor-mode agent instead of a startup
// error about a driver that was never going to be there.
func Listen() (net.Listener, error) { return nil, ErrNoShim }
