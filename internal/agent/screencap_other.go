//go:build !linux

package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// screenCapture: screenshot watching is Linux only for now.
func (a *Agent) screenCapture(context.Context) error { return verdict.ErrNoShim }
