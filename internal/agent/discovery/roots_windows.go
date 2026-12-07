//go:build windows

package discovery

import (
	"os"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
)

// defaultRoots are where user data lives on Windows.
//
// The user profile trees, not the whole of C:. Scanning Windows and Program
// Files finds nothing but costs the whole night, and the files a bank cares
// about -- exports, spreadsheets, downloads -- are all under the profiles.
//
// DLP-1: for the service that means every real user's profile, not
// %USERPROFILE%, which for SYSTEM is config\systemprofile under the Windows
// directory. Configured roots replace this entirely.
func defaultRoots() []string {
	if homes := collectors.UserHomes(); len(homes) > 0 {
		return homes
	}
	if drive := os.Getenv("SystemDrive"); drive != "" {
		return []string{drive + `\Users`}
	}
	return []string{`C:\Users`}
}
