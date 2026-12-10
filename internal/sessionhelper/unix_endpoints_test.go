//go:build linux || darwin

package sessionhelper

import (
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// The helper runs as the signed-in user and cannot read a system agent's
// data directory, so it must still try the system agent's channel, first.
func TestSessionHelperTriesTheSystemAgentFirst(t *testing.T) {
	eps := sessionEndpoints()
	if len(eps) == 0 {
		t.Fatal("no endpoints")
	}
	sys := browser.SystemEndpoint()
	if sys == "" {
		t.Skip("no system endpoint on this platform")
	}
	want := filepath.Join(filepath.Dir(sys), sessionipc.SocketName)
	if eps[0] != want {
		t.Fatalf("first endpoint = %q, want the system agent's %q (all: %v)", eps[0], want, eps)
	}
}
