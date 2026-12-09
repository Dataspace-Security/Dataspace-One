//go:build !linux

package agent

import "context"

// OpenSocketPath is unused where opening encrypted files is not supported yet.
var OpenSocketPath = ""

// openSocketLoop: opening encrypted files on this platform is not built yet
// (Windows needs a named pipe and its own caller identification).
func (a *Agent) openSocketLoop(context.Context) {}
