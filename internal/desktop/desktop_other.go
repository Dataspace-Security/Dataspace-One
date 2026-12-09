//go:build !linux && !darwin

package desktop

import (
	"context"
	"os/exec"
)

// Sessions: Windows uses its own session API (internal/agent).
func Sessions() []Session { return nil }

func (s Session) Command(ctx context.Context, argv ...string) *exec.Cmd {
	return exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- unused on this platform
}

func Foreground([]string) string { return "" }
