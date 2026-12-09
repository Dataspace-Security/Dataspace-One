//go:build !linux && !windows

package agent

import (
	"context"
	"errors"
	"net"
)

// OpenSocketPath is unused where opening encrypted files is not supported yet.
var OpenSocketPath = ""

// openSocketLoop: opening encrypted files on macOS is not built yet.
func (a *Agent) openSocketLoop(context.Context) {}

func dialOpen(string) (net.Conn, error) {
	return nil, errors.New("not supported on this system")
}
