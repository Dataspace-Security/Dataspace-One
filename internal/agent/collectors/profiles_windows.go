//go:build windows

package collectors

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// privilegedAgent is the agent running as the service: LocalSystem, or the
// local or network service account. Those profiles are nobody's, and the
// service can read every user's.
func privilegedAgent() bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err == nil {
		sid := tu.User.Sid
		if sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinLocalServiceSid) ||
			sid.IsWellKnown(windows.WinNetworkServiceSid) {
			return true
		}
	}
	return isServiceHome(os.Getenv("USERPROFILE"))
}

// profileHomes lists real users' profiles from the registry's ProfileList,
// the same record Windows uses to load a profile at sign-in, so a profile
// redirected off C:\Users is still found. Only domain and local accounts
// (S-1-5-21-) and Entra ID accounts (S-1-12-1-): the S-1-5-18/19/20 system
// profiles are skipped. C:\Users is listed instead if the key cannot be read.
func profileHomes() []string {
	if homes := registryProfiles(); len(homes) > 0 {
		return homes
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	return listHomes(drive+`\Users`, skipProfileName)
}

func registryProfiles() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey,
		registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	sids, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var out []string
	for _, sid := range sids {
		// A .bak key is Windows' copy of a profile it failed to load.
		if !(strings.HasPrefix(sid, "S-1-5-21-") || strings.HasPrefix(sid, "S-1-12-1-")) ||
			strings.HasSuffix(sid, ".bak") {
			continue
		}
		sk, err := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		path, _, err := sk.GetStringValue("ProfileImagePath")
		sk.Close()
		if err != nil || path == "" {
			continue
		}
		if expanded, err := registry.ExpandString(path); err == nil {
			path = expanded
		}
		if skipProfileName(filepath.Base(path)) {
			continue
		}
		if fi, err := os.Stat(path); err == nil && fi.IsDir() {
			out = append(out, path)
		}
	}
	return out
}

func skipProfileName(name string) bool {
	switch strings.ToLower(name) {
	case "default", "default user", "public", "all users", "defaultuser0", "defaultapppool":
		return true
	}
	return false
}

func ownHome() string { return os.Getenv("USERPROFILE") }

// isServiceHome is a service account's profile, under the Windows directory.
func isServiceHome(home string) bool {
	lower := strings.ToLower(home)
	return home == "" ||
		strings.Contains(lower, `\system32\config\systemprofile`) ||
		strings.Contains(lower, `\serviceprofiles\`)
}
