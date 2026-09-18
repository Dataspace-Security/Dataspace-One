//go:build windows

package discovery

import "os"

// defaultRoots are where user data lives on Windows.
//
// The user profile tree, not the whole of C:. Scanning Windows and Program
// Files finds nothing but costs the whole night, and the files a bank cares
// about -- exports, spreadsheets, downloads -- are all under the profile.
func defaultRoots() []string {
	if profile := os.Getenv("USERPROFILE"); profile != "" {
		return []string{profile}
	}
	if drive := os.Getenv("SystemDrive"); drive != "" {
		return []string{drive + `\Users`}
	}
	return []string{`C:\Users`}
}
