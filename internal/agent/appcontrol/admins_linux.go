//go:build linux

package appcontrol

import (
	"os"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// ReadAdmins lists members of sudo, wheel and admin from the local files.
// Accounts that get administration from a directory (an LDAP or SSSD group
// named in sudoers) are not in /etc/group and are not seen.
func ReadAdmins() ([]protocol.LocalAdmin, bool) {
	g, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, false
	}
	p, _ := os.ReadFile("/etc/passwd")
	return ParseGroupFile(string(g), string(p)), true
}
