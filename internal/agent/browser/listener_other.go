//go:build !windows

package browser

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// PipeName has no meaning off Windows; it is declared so callers compile.
const PipeName = ""

// EndpointFor is the Unix socket the host connects to.
func EndpointFor(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "browser.sock")
}

// Listen opens a Unix socket beside the agent's other state.
//
// Windows is the shipping target and gets a named pipe; this exists so the
// channel can be developed and tested on the machines the team actually uses,
// and so a future macOS agent has a transport already in place rather than a
// stub to discover late.
//
// The socket is created 0666 on purpose. The browser's host process runs as the
// logged-in user and the agent runs as a service, so a mode that only the
// service could open would make the channel unusable -- the same reasoning as
// the Windows DACL, and the same mitigation: the endpoint is designed to be
// worth nothing to reach.
func Listen(dataDir string) (net.Listener, error) {
	path := EndpointFor(dataDir)
	if path == "" {
		return nil, fmt.Errorf("browser: no data directory to place the socket in")
	}

	// Unix sockets have a hard path limit in the kernel's sockaddr_un -- 104
	// bytes on Darwin, 108 on Linux -- and exceeding it fails with a bare
	// "invalid argument" that says nothing about why. Checked here so that a
	// deeply nested data directory produces an error an operator can act on
	// rather than one they have to go and look up.
	const maxSocketPath = 100
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf(
			"browser: socket path %q is %d bytes, over the %d-byte kernel limit; "+
				"use a shorter data directory", path, len(path), maxSocketPath)
	}

	// A socket left behind by a killed agent has to be cleared, or every
	// subsequent start fails with "address already in use". A socket a *running*
	// agent is serving must not be: unlinking it and binding a new one always
	// succeeds, so the second agent would silently take the channel and the
	// first would sit accepting on a path nothing can reach any more.
	//
	// The difference between the two is not visible from the filesystem, so it
	// is settled by connecting. Something answers: live, refuse. Nothing
	// answers: stale, clear it.
	if _, err := os.Stat(path); err == nil {
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil, fmt.Errorf("browser: %s is already being served by another agent", path)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("browser: clear stale socket: %w", err)
		}
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("browser: listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, fmt.Errorf("browser: open the socket to the logged-in user: %w", err)
	}
	return ln, nil
}

// Dial connects to the agent's browser channel.
func Dial(endpoint string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", endpoint, timeout)
}
