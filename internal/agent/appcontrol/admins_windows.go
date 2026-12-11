//go:build windows

package appcontrol

import (
	"context"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// ReadAdmins lists the built-in Administrators group by its SID through
// CIM, which (unlike Get-LocalGroupMember) does not fail on a member whose
// account no longer resolves, and works whatever the group is called in the
// system's language. A domain group that is itself a member is shown as the
// group, not expanded.
func ReadAdmins() ([]protocol.LocalAdmin, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ps := filepath.Join(sysroot.Path(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	out, err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command",
		`Get-CimInstance Win32_Group -Filter "SID='S-1-5-32-544'" | `+
			`Get-CimAssociatedInstance -Association Win32_GroupUser | `+
			`ForEach-Object { [Console]::Out.WriteLine($_.Domain + '\' + $_.Name) }`).Output() // #nosec G204 -- fixed script
	if err != nil {
		return nil, false
	}
	return ParseWindowsAdmins(string(out)), true
}
