package collectors

import (
	"os"
	"path/filepath"
	"strings"
)

// DLP-1: where users' work lives, for the file watcher and the discovery
// scanner alike.
//
// The defaults used to come from the agent's own home directory. For the
// Windows service that is C:\Windows\System32\config\systemprofile and for a
// Unix root daemon it is /root or /var/root, so a system install watched and
// scanned the one profile no person works in and nobody's Desktop, Documents
// or Downloads. A privileged agent now enumerates real user profiles; a
// per-user agent keeps its own home, which is all it can read anyway.
//
// Enumerated once, at start. A user who signs in to the machine for the first
// time afterwards is picked up on the next agent restart; walking the profile
// list on a timer would cost every machine something for a rare event.

// UserHomes returns the home directories worth watching and scanning by
// default: every real user's profile when the agent runs as SYSTEM or root,
// otherwise the current user's own home. Never the service account's.
func UserHomes() []string {
	var homes []string
	if privilegedAgent() {
		homes = profileHomes()
	}
	if len(homes) == 0 {
		if home := ownHome(); home != "" && !isServiceHome(home) {
			homes = []string{home}
		}
	}
	return dedupePaths(homes)
}

// DefaultWatchPaths are the directories worth watching when none are
// configured: where users' own work lives, not the whole disk. An explicit
// -watch list replaces this entirely (NewFileCollector).
func DefaultWatchPaths() []string {
	return workFolders(UserHomes())
}

// workFolders is the Desktop, Documents and Downloads of each home that has
// them.
func workFolders(homes []string) []string {
	var out []string
	for _, home := range homes {
		for _, sub := range []string{"Desktop", "Documents", "Downloads"} {
			path := filepath.Join(home, sub)
			if fi, err := os.Stat(path); err == nil && fi.IsDir() {
				out = append(out, path)
			}
		}
	}
	return out
}

// listHomes lists the directories directly under base whose names skip does
// not reject. Symlinks and junctions are not followed: "Default User" and
// "All Users" on Windows are junctions to profiles that are not anybody's.
func listHomes(base string, skip func(name string) bool) []string {
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || skip(name) {
			continue
		}
		if e.Type()&os.ModeSymlink != 0 || !e.IsDir() {
			continue
		}
		out = append(out, filepath.Join(base, name))
	}
	return out
}

func dedupePaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := paths[:0:0]
	for _, p := range paths {
		key := strings.ToLower(filepath.Clean(p))
		if p == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}
