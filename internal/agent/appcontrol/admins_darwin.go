//go:build darwin

package appcontrol

import (
	"context"
	"os/exec"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// ReadAdmins lists the local admin group's members through dscl.
func ReadAdmins() ([]protocol.LocalAdmin, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership").Output()
	if err != nil {
		return nil, false
	}
	return ParseDsclMembers(string(out)), true
}
