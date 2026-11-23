//go:build windows

package browser

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Microsoft/go-winio"
)

// PipeName is where the native-messaging host connects.
const PipeName = `\\.\pipe\dataspace-dlp-browser`

// EndpointFor names the endpoint for logging. The pipe is machine-wide on
// Windows, so the data directory plays no part in it.
func EndpointFor(string) string { return PipeName }

// HostEndpoints is the one pipe, whatever the host was told.
func HostEndpoints(string) []string { return []string{PipeName} }

// userName is unused on Windows: pipe connections are not identified yet
// (PeerOf reports false for them), so browser events there keep the agent's
// default user, as before. Declared so peer.go compiles.
func userName(uid uint32) string { return "uid:" + strconv.FormatUint(uint64(uid), 10) }

// Listen opens the browser channel.
//
// The DACL is the interesting difference from the verdict pipe, and it is
// deliberately weaker: this one grants access to authenticated users, because
// the process on the other end is a browser child process running as the logged-
// in user. There is no way to make that endpoint privileged, so the design
// instead makes it worth nothing to hold -- see the package comment. Nothing
// reachable here reads policy, reads the spool, lowers a verdict, or suppresses
// an event.
//
// The squatting defence is the same and matters as much: ListenPipe creates the
// first instance with a FILE_CREATE disposition, so the call fails outright if
// the name is already taken. A local user who wins the race at boot would
// otherwise own the name and answer "allow" to every upload the extension asks
// about. Failing to open is the right outcome -- an unavailable browser channel
// is reported on the next heartbeat, and a channel that silently permits
// everything is not.
//
// Not verified on Windows. This file compiles and vets for windows/amd64 and
// windows/386 on every change and has never been executed. See docs/AGENT.md.
func Listen(dataDir string) (net.Listener, error) {
	_ = filepath.Clean(dataDir)
	ln, err := winio.ListenPipe(PipeName, &winio.PipeConfig{
		// SY: SYSTEM, BA: Administrators, AU: authenticated users. AU is what
		// lets the browser's host process connect at all.
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
		InputBufferSize:    MaxMessageBytes,
		OutputBufferSize:   MaxMessageBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("browser: listen on %s: %w", PipeName, err)
	}
	return ln, nil
}

// Dial connects to the agent's browser channel.
//
// The endpoint argument is ignored: the pipe name is machine-wide, and taking
// it from the caller would let anything that can set a command line point the
// host at a pipe of its own choosing.
func Dial(_ string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(PipeName, &timeout)
}
