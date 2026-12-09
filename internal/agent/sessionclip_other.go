//go:build !windows

package agent

import "context"

// sessionLoop: only Windows separates the service from the person's
// clipboard this way. Linux and macOS clipboard monitoring is not built.
func (a *Agent) sessionLoop(context.Context) {}
