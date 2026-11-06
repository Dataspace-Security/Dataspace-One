//go:build !linux

package verdict

import (
	"context"
	"log/slog"
)

// StartLocalEnforcer has nothing to start off Linux: Windows enforces through
// the kernel shim over the named pipe (Listen), and macOS has no user-mode
// permission-event API available to this agent. It reports ErrNoShim so the
// caller treats it as "monitor only".
func StartLocalEnforcer(ctx context.Context, srv *Server, log *slog.Logger, opt LocalOptions) error {
	return ErrNoShim
}
