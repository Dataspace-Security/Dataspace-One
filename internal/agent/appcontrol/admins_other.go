//go:build !linux && !darwin && !windows

package appcontrol

import "github.com/dataspace-security/dssone/internal/protocol"

// ReadAdmins knows nothing here.
func ReadAdmins() ([]protocol.LocalAdmin, bool) { return nil, false }
