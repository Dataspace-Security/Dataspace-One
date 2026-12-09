// Package desktop finds the people signed in to a desktop on this machine and
// runs programs in their sessions, for a service that runs as root with no
// display of its own: the session helper's watcher (internal/agent), the
// organisation-link window (cmd/dssone-agent), and the foreground-app lookup.
package desktop

import (
	"os/exec"
	"path/filepath"
	"strings"
)

// Session is one person's desktop session as root sees it.
type Session struct {
	User string
	UID  int
	// Env is what a window or a clipboard tool needs to reach the session:
	// DISPLAY, WAYLAND_DISPLAY, XAUTHORITY, XDG_RUNTIME_DIR,
	// DBUS_SESSION_BUS_ADDRESS (Linux).
	Env []string
}

// Getenv is a variable of the session's environment.
func (s Session) Getenv(key string) string {
	for _, kv := range s.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// sessionKeys are the environment variables kept for a session.
var sessionKeys = []string{"DISPLAY=", "WAYLAND_DISPLAY=", "XAUTHORITY=", "XDG_RUNTIME_DIR=", "DBUS_SESSION_BUS_ADDRESS="}

// keepSessionEnv keeps the session variables of one process's environment,
// and reports whether it names a display.
func keepSessionEnv(environ [][]byte) ([]string, bool) {
	var env []string
	display := false
	for _, kv := range environ {
		s := string(kv)
		for _, k := range sessionKeys {
			if strings.HasPrefix(s, k) && len(s) > len(k) {
				env = append(env, s)
				display = display || k == "DISPLAY=" || k == "WAYLAND_DISPLAY="
			}
		}
	}
	return env, display
}

// exeName is an executable path's file name, as the AI-app list names it.
func exeName(path string) string {
	return filepath.Base(strings.TrimSuffix(strings.TrimSpace(path), " (deleted)"))
}

// lookPath is a seam for tests.
var lookPath = exec.LookPath
