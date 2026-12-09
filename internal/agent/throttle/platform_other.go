//go:build !linux && !darwin && !windows

package throttle

import (
	"context"
	"time"
)

func lowerProcessPriority() error      { return nil }
func enterBackground() error           { return nil }
func idleTime() (time.Duration, bool)  { return 0, false }
func metered(ctx context.Context) bool { return false }
