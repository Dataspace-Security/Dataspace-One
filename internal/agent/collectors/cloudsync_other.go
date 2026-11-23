//go:build !windows

package collectors

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

// DiscoverSyncRoots finds the sync folders of every user on the machine when
// the agent runs as root (the system service), or of the agent's own user
// otherwise (a per-user install).
//
// macOS: ~/Library/CloudStorage (OneDrive, Google Drive, Dropbox), iCloud
// Drive, and Dropbox's info.json for a Dropbox that predates File Provider.
// Linux: Dropbox's info.json -- the only one of these clients that ships for
// Linux.
func DiscoverSyncRoots() []SyncRoot {
	var out []SyncRoot
	for _, home := range userHomes() {
		out = append(out, syncRootsIn(home, runtime.GOOS)...)
	}
	return dedupeRoots(out)
}

// syncRootsIn reads one home directory's sync clients. goos is a parameter
// so the macOS layout is testable anywhere.
func syncRootsIn(home, goos string) []SyncRoot {
	var out []SyncRoot
	if data, err := os.ReadFile(filepath.Join(home, ".dropbox", "info.json")); err == nil {
		out = append(out, existing(ParseDropboxInfo(data))...)
	}
	if goos != "darwin" {
		return out
	}
	cloud := filepath.Join(home, "Library", "CloudStorage")
	if entries, err := os.ReadDir(cloud); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if root, ok := CloudStorageRoot(cloud, e.Name()); ok {
				out = append(out, root)
			}
		}
	}
	icloud := filepath.Join(home, "Library", "Mobile Documents", "com~apple~CloudDocs")
	if fi, err := os.Stat(icloud); err == nil && fi.IsDir() {
		out = append(out, ICloudRoot(icloud))
	}
	return out
}

// existing keeps the roots whose folder is there.
func existing(roots []SyncRoot) []SyncRoot {
	var out []SyncRoot
	for _, r := range roots {
		if fi, err := os.Stat(r.Path); err == nil && fi.IsDir() {
			out = append(out, r)
		}
	}
	return out
}

// userHomes is every user's home when running as root, else the agent's own.
func userHomes() []string {
	if os.Geteuid() != 0 {
		if home, err := os.UserHomeDir(); err == nil {
			return []string{home}
		}
		return nil
	}
	base := "/home"
	if runtime.GOOS == "darwin" {
		base = "/Users"
	}
	var out []string
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") || name == "Shared" || name == "Guest" {
			continue
		}
		out = append(out, filepath.Join(base, name))
	}
	if u, err := user.Lookup("root"); err == nil && u.HomeDir != "" && runtime.GOOS != "darwin" {
		out = append(out, u.HomeDir)
	}
	return out
}
