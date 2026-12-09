//go:build !windows && !linux && !darwin

package agent

import "context"

// sessionLoop: no session helper on this platform.
func (a *Agent) sessionLoop(context.Context) {}
