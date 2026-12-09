//go:build !linux && !darwin && !windows

package appcontrol

import "errors"

// ListProcesses is not available here.
func ListProcesses() ([]Proc, error) {
	return nil, errors.New("appcontrol: no process list on this platform")
}
