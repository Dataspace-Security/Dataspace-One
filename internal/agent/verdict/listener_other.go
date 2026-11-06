//go:build !windows && !darwin

package verdict

import "net"

// PipeName has no meaning here; it is declared so callers compile.
const PipeName = ""

// Listen reports that there is nothing to listen for.
//
// Windows (named pipe) and macOS (Unix socket) have their own listeners. On
// Linux enforcement is done in user mode by StartLocalEnforcer (fanotify), not
// through a socket, so the agent treats this as "run without a shim channel"
// rather than as a failure.
func Listen() (net.Listener, error) { return nil, ErrNoShim }
