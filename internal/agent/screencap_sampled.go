//go:build windows || darwin

package agent

import (
	"context"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/screenwatch"
)

// screenCapture on Windows and macOS: the capture folders, the capture
// tools and (macOS) the screen-recording permission, in user mode
// (internal/agent/screenwatch). A saved capture is read with OCR by the
// decision loop and a Block moves it into the vault (shouldQuarantine), as
// on Linux; the capture itself has already happened.
func (a *Agent) screenCapture(ctx context.Context) error {
	w := &screenwatch.Watch{
		Platform: screenwatch.New(),
		Emit:     func(obs collector.Observation) { go a.handle(obs) },
		Log:      a.log,
	}
	return w.Run(ctx)
}
