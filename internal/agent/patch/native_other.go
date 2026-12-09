//go:build !windows

package agent

import "context"

// Only Windows has the Windows Update Agent.
const nativeWindowsUpdate = false

var nativePowerShell func(ctx context.Context, script string, env ...string) ([]byte, error)
