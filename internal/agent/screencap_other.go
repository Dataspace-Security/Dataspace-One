//go:build !linux && !windows && !darwin

package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// screenCapture: no screenshot watch on this system.
func (a *Agent) screenCapture(context.Context) error { return verdict.ErrNoShim }
