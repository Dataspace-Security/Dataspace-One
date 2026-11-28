//go:build linux

package service

import (
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

// The unit asks systemd for /run/<RuntimeDirectory>; the agent serves the
// browser channel from browser.SystemRuntimeDir. Were the two to differ, the
// agent would try to create its own directory under a /run that
// ProtectSystem=strict has made read-only, and the extension would reach
// nothing again.
func TestTheUnitsRuntimeDirectoryIsWhereTheBrowserChannelListens(t *testing.T) {
	if got, want := filepath.Join("/run", RuntimeDirectory), browser.SystemRuntimeDir(); got != want {
		t.Fatalf("unit RuntimeDirectory resolves to %s, but the agent listens in %s", got, want)
	}
}
