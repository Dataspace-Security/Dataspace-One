//go:build windows

package verdict

import (
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
)

// Windows is one of three platform listeners: this file (named pipe),
// listener_darwin.go (Unix socket) and listener_other.go (ErrNoShim stub for
// Linux, where StartLocalEnforcer is used instead).
//
// The minifilter does not use this pipe: it talks to the agent over a filter
// communication port, with the agent as the client (fltport.go,
// listener_windows_fltport.go). The pipe stays because the dssonectl shim
// simulator and the agent's own tests drive the decision path through it,
// and because removing a listener is a behaviour change nobody asked for. It
// carries the same frames and the same rules.

// PipeName is where the kernel shim connects.
const PipeName = `\\.\pipe\dataspace-dlp-verdict`

// Listen opens the verdict pipe.
//
// Two security properties matter here and both are in the descriptor below.
//
// The DACL grants access to SYSTEM and to Administrators only. Without it any
// local user could connect and feed us fabricated requests -- not a way to
// bypass enforcement, since the kernel still applies whatever we answer to the
// operation *it* intercepted, but a way to fill a tenant's console with
// invented incidents about colleagues.
//
// The second is what actually prevents a bypass, and it comes from ListenPipe
// itself: it creates the first instance with a FILE_CREATE disposition, so the
// call fails outright if the name is already taken. Windows lets any process
// create a pipe by name, and without that a local user who wins the race at
// boot owns the name -- the driver connects to them instead of to us and they
// answer "allow" to everything. Failing to start is the right outcome: a
// service that will not run is an alert, an agent that silently enforces
// nothing is not.
//
// Not verified on Windows. Nobody on this team runs it; this file compiles and
// vets for windows/amd64 and windows/386 on every change and has never been
// executed. See docs/AGENT.md.
func Listen() (net.Listener, error) {
	ln, err := winio.ListenPipe(PipeName, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
		InputBufferSize:    MaxFrameBytes,
		OutputBufferSize:   responseBytes * 64,
	})
	if err != nil {
		return nil, fmt.Errorf("verdict: listen on %s: %w", PipeName, err)
	}
	return ln, nil
}
