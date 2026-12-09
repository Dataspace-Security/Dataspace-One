//go:build !windows && !darwin

package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// runAppChannels is the Linux app gate (fanotify permission events on the
// home filesystems): a deny stops the open, so these channels are enforced
// here. Elsewhere StartAppGate reports ErrNoShim.
func (a *Agent) runAppChannels(ctx context.Context, opt verdict.AppGateOptions) error {
	return startAppGate(ctx, a.shim, a.log, opt)
}
