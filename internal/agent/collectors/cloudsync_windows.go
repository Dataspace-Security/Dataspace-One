//go:build windows

package collectors

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// DiscoverSyncRoots finds the sync folders of every signed-in user.
//
// The agent is a service, so HKEY_CURRENT_USER is the service account's own
// hive; each person's is HKEY_USERS\<SID>, loaded while they are signed in
// -- which is when they are saving files. Their profile folder comes from
// the ProfileList key. Per user:
//
//   - OneDrive: Software\Microsoft\OneDrive\Accounts\<Personal|BusinessN>
//   - Google Drive for desktop: Software\Google\DriveFS, PerAccountPreferences
//   - Dropbox: <profile>\AppData\Local\Dropbox\info.json (or Roaming)
//   - iCloud for Windows: <profile>\iCloudDrive
//
// Not yet tested on a Windows machine with these clients installed.
func DiscoverSyncRoots() []SyncRoot {
	var out []SyncRoot
	for _, sid := range loadedUserSIDs() {
		out = append(out, oneDriveFor(sid)...)
		out = append(out, driveFSFor(sid)...)
		profile := profilePath(sid)
		if profile == "" {
			continue
		}
		for _, sub := range []string{`AppData\Local\Dropbox\info.json`, `AppData\Roaming\Dropbox\info.json`} {
			if data, err := os.ReadFile(filepath.Join(profile, sub)); err == nil {
				out = append(out, existingDirs(ParseDropboxInfo(data))...)
				break
			}
		}
		icloud := filepath.Join(profile, "iCloudDrive")
		if fi, err := os.Stat(icloud); err == nil && fi.IsDir() {
			out = append(out, ICloudRoot(icloud))
		}
	}
	return dedupeRoots(existingDirs(out))
}

var userSID = regexp.MustCompile(`^S-1-(5-21|12-1)(-[0-9]+)+$`)

// loadedUserSIDs are the HKEY_USERS hives of people, not services or the
// _Classes halves.
func loadedUserSIDs() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range names {
		if userSID.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

func oneDriveFor(sid string) []SyncRoot {
	base := sid + `\Software\Microsoft\OneDrive\Accounts`
	k, err := registry.OpenKey(registry.USERS, base, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	keys, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	accounts := map[string]map[string]string{}
	for _, name := range keys {
		ak, err := registry.OpenKey(registry.USERS, base+`\`+name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		values := map[string]string{}
		for _, v := range []string{"UserFolder", "UserEmail", "ServiceEndpointUri"} {
			if s, _, err := ak.GetStringValue(v); err == nil {
				values[v] = s
			}
		}
		ak.Close()
		accounts[name] = values
	}
	return OneDriveRoots(accounts)
}

func driveFSFor(sid string) []SyncRoot {
	k, err := registry.OpenKey(registry.USERS, sid+`\Software\Google\DriveFS`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	raw, _, err := k.GetStringValue("PerAccountPreferences")
	if err != nil {
		// Installed, signed in, never changed a preference: Drive mounts at G:.
		return []SyncRoot{{Provider: ProviderGoogleDrive, Path: `G:\`, Host: providerHosts[ProviderGoogleDrive]}}
	}
	return ParseDriveFSPreferences(raw)
}

func profilePath(sid string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	p, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return ""
	}
	// REG_EXPAND_SZ: "%SystemDrive%\Users\name".
	if expanded, err := registry.ExpandString(p); err == nil {
		p = expanded
	}
	return strings.TrimSpace(p)
}

func existingDirs(roots []SyncRoot) []SyncRoot {
	var out []SyncRoot
	for _, r := range roots {
		if fi, err := os.Stat(r.Path); err == nil && fi.IsDir() {
			out = append(out, r)
		}
	}
	return out
}
