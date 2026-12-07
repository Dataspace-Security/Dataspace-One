//go:build !windows

package collectors

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// homesBase is where user homes live: /home on Linux, /Users on macOS.
func homesBase() string {
	if runtime.GOOS == "darwin" {
		return "/Users"
	}
	return "/home"
}

// privilegedAgent is a root daemon, which can read every user's home.
func privilegedAgent() bool { return os.Geteuid() == 0 }

// profileHomes lists the real users' homes. macOS keeps a shared folder and
// the guest account's under /Users; neither is a person's work.
func profileHomes() []string {
	return listHomes(homesBase(), skipHomeName)
}

func skipHomeName(name string) bool {
	switch strings.ToLower(name) {
	case "shared", "guest", "lost+found":
		return true
	}
	return false
}

func ownHome() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// isServiceHome is root's own home, which is never where a person works.
func isServiceHome(home string) bool {
	switch filepath.Clean(home) {
	case "/root", "/var/root":
		return true
	}
	return false
}
