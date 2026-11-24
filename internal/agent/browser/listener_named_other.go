//go:build !windows

package browser

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// ListenNamed opens another local channel beside the browser channel, under
// the same rules: a system agent serves it from the runtime directory to
// every user, a per-user agent from its data directory to itself, and every
// connection carries the kernel's word for who is on the other end (PeerOf).
// Remote connect's helper channel is the one user (internal/remoteipc).
func ListenNamed(dataDir, name string) (net.Listener, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("browser: no data directory to place the socket in")
	}
	plan := planFor(dataDir, config.SystemDataDir(), SystemRuntimeDir(), os.Geteuid())
	plan.path = filepath.Join(filepath.Dir(plan.path), name)
	return listen(plan)
}

// NamedEndpoints lists where a client looks for a named channel, in the
// order HostEndpoints looks for the browser one.
func NamedEndpoints(dataDir, name string) []string {
	var out []string
	for _, e := range HostEndpoints(dataDir) {
		out = append(out, filepath.Join(filepath.Dir(e), name))
	}
	return out
}

// DialEndpoint connects to a named channel with Dial's checks: it refuses an
// endpoint served by anyone but root or this user.
func DialEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	return Dial(endpoint, timeout)
}
