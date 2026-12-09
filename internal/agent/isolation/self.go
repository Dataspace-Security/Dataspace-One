package isolation

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Self is how a firewall rule can tell the agent's own traffic from every
// other program's. The control plane and the proxy the agent rides to it
// stay reachable while a device is isolated only so the agent can be let
// back on; any other program reaching them -- a browser through the
// corporate proxy above all -- is a path out of the isolation. Each backend
// scopes those rules as tightly as its firewall can and reports how tightly
// (Backend.Scope).
type Self struct {
	// UID is the user id the agent runs as; -1 where there is none
	// (Windows).
	UID int
	// Cgroup is the agent's cgroup v2 path, relative to /sys/fs/cgroup and
	// without a leading slash ("system.slice/DataspaceDLPAgent.service"),
	// when the agent runs in a systemd service's own cgroup on the unified
	// hierarchy. Empty otherwise, and on every other OS.
	Cgroup string
	// Image is the agent's executable, resolved the way the self-updater
	// resolves the binary it swaps (os.Executable, then symlinks), so it is
	// the path the service manager starts. The Windows backend's WFP permit
	// matches the agent by it (wfp.go). Empty when it cannot be found.
	Image string
}

// cgroupRoot is where the unified cgroup hierarchy is mounted. nft resolves
// a "socket cgroupv2" path below it, and the kernel's cgroup match for
// iptables resolves the same path.
const cgroupRoot = "/sys/fs/cgroup"

// DetectSelf reads the running agent's identity.
func DetectSelf() Self {
	s := Self{UID: os.Getuid(), Image: AgentImage()}
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			s.Cgroup = ServiceCgroup(string(data), func(p string) bool {
				_, err := os.Stat(p) // #nosec G703 -- fixed firewall tool locations
				return err == nil
			})
		}
	}
	return s
}

// AgentImage is the running agent's executable: os.Executable with symlinks
// resolved, exactly as the agent hands its path to the self-updater, which
// swaps the new binary in at that same path. "" when it cannot be found.
func AgentImage() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe
}

// ServiceCgroup picks the cgroup a firewall rule can match the agent by out
// of /proc/self/cgroup's text, or "" when there is none that is safe to use:
//
//   - only the unified (v2) hierarchy mounted at /sys/fs/cgroup; on a hybrid
//     v1/v2 system the v2 tree is elsewhere and nft would not find the path;
//   - only a systemd service's own cgroup (the path ends in ".service"),
//     which holds that service's processes and nothing else. A login
//     session's scope, or the root cgroup of a container, would admit every
//     program the person runs;
//   - only a path made of characters that need no quoting in an nft rule.
//
// exists says whether a path is there.
func ServiceCgroup(procSelfCgroup string, exists func(string) bool) string {
	if !exists(cgroupRoot + "/cgroup.controllers") {
		return ""
	}
	for _, line := range strings.Split(procSelfCgroup, "\n") {
		path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
		if !ok {
			continue
		}
		path = strings.Trim(path, "/")
		if path == "" || !strings.HasSuffix(path, ".service") || !plainCgroupPath(path) {
			return ""
		}
		if !exists(cgroupRoot + "/" + path) {
			return ""
		}
		return path
	}
	return ""
}

func plainCgroupPath(p string) bool {
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '@', r == ':', r == '/':
		default:
			return false
		}
	}
	return !strings.Contains(p, "//") && !strings.Contains(p, "..")
}

// cgroupLevel is the depth of a cgroup path below the root, which is what
// nft's "socket cgroupv2 level" compares at: "system.slice/x.service" is 2.
func cgroupLevel(path string) int {
	return strings.Count(path, "/") + 1
}

// uidScope is the scope a rule matching the agent's user id gives.
func uidScope(uid int) string {
	switch {
	case uid == 0:
		return protocol.IsolationScopeRoot
	case uid > 0:
		return protocol.IsolationScopeAccount
	}
	return protocol.IsolationScopeAll
}

// linuxScope is how tightly a Linux backend scopes the agent's rules for s:
// by cgroup when there is one, by user id otherwise.
func linuxScope(s Self) string {
	if s.Cgroup != "" {
		return protocol.IsolationScopeAgent
	}
	return uidScope(s.UID)
}
