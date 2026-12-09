package remote

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

// Logind is the part of org.freedesktop.login1 the Linux check reads.
type Logind interface {
	// SeatActiveSession is the id of the session active on seat, "" when
	// the seat has none. An error means logind could not be asked.
	SeatActiveSession(seat string) (string, error)
	// SessionProperties are one session's properties by name (Name, User,
	// Type, Class, State, Active, Remote), as logind reports them.
	SessionProperties(id string) (map[string]string, error)
}

// LogindSessions is Sessions on Linux: the active session is the one
// logind says is active on seat0 -- a local, graphical (x11, wayland, mir),
// user-class session in state active -- and the helper's process must run as
// that session's user, by the uid the kernel gave for the socket's peer
// (SO_PEERCRED). Nothing falls back to the owner of /dev/console, which is
// root on many machines.
type LogindSessions struct {
	Logind Logind
	// PeerUID is the kernel's word on the peer of c. nil uses the agent's
	// listener (browser.PeerOf).
	PeerUID func(c net.Conn) (uid uint32, user string, ok bool)
}

// Active implements Sessions.
func (l LogindSessions) Active() (Session, error) {
	if l.Logind == nil {
		return Session{}, ErrSessionSourceUnavailable
	}
	id, err := l.Logind.SeatActiveSession("seat0")
	if err != nil {
		return Session{}, fmt.Errorf("%w: logind: %v", ErrSessionSourceUnavailable, err)
	}
	if id == "" {
		return Session{}, ErrNoActiveSession
	}
	p, err := l.Logind.SessionProperties(id)
	if err != nil {
		return Session{}, fmt.Errorf("%w: logind session %s: %v", ErrSessionSourceUnavailable, id, err)
	}
	switch {
	case p["Active"] != "yes", p["State"] != "active", p["Remote"] == "yes", p["Class"] != "user":
		return Session{}, ErrNoActiveSession
	}
	switch p["Type"] {
	case "x11", "wayland", "mir":
	default:
		return Session{}, ErrNoActiveSession
	}
	uid, err := strconv.ParseUint(strings.TrimSpace(p["User"]), 10, 32)
	if err != nil {
		return Session{}, fmt.Errorf("%w: logind session %s has no user", ErrSessionSourceUnavailable, id)
	}
	return Session{Key: "uid:" + strconv.FormatUint(uid, 10), User: p["Name"]}, nil
}

// PeerOf implements Sessions.
func (l LogindSessions) PeerOf(c net.Conn) (Session, error) {
	peer := l.PeerUID
	if peer == nil {
		peer = kernelPeer
	}
	uid, user, ok := peer(c)
	if !ok {
		return Session{}, errors.New("the channel did not name its peer")
	}
	return Session{Key: "uid:" + strconv.FormatUint(uint64(uid), 10), User: user}, nil
}

// kernelPeer is the peer the agent's unix-socket listener identified.
func kernelPeer(c net.Conn) (uint32, string, bool) {
	p, ok := browser.PeerOf(c)
	if !ok {
		return 0, "", false
	}
	return p.UID, p.User, true
}

// Loginctl asks logind over the system bus through loginctl, which ships
// with systemd-logind itself. Only absolute paths are run.
type Loginctl struct {
	// Path overrides the binary. Tests only.
	Path string
}

var loginctlPaths = []string{"/usr/bin/loginctl", "/bin/loginctl"}

func (l Loginctl) run(args ...string) (map[string]string, error) {
	path := l.Path
	if path == "" {
		for _, p := range loginctlPaths {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				path = p
				break
			}
		}
	}
	if path == "" {
		return nil, errors.New("loginctl is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, append([]string{"--no-pager"}, args...)...) // #nosec G204 -- loginctl at a fixed path with fixed arguments
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("loginctl %s: %w", args[0], err)
	}
	return parseProperties(string(out)), nil
}

// parseProperties reads loginctl show-* output: one Name=value per line.
func parseProperties(out string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k != "" {
			props[k] = v
		}
	}
	return props
}

// SeatActiveSession implements Logind.
func (l Loginctl) SeatActiveSession(seat string) (string, error) {
	p, err := l.run("show-seat", seat, "-p", "ActiveSession")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(p["ActiveSession"]), nil
}

// SessionProperties implements Logind.
func (l Loginctl) SessionProperties(id string) (map[string]string, error) {
	if !validSessionID(id) {
		return nil, fmt.Errorf("logind named an unusable session id %q", id)
	}
	return l.run("show-session", id, "-p", "Name", "-p", "User", "-p", "Type", "-p", "Class",
		"-p", "State", "-p", "Active", "-p", "Remote")
}

// validSessionID accepts what logind names sessions ("2", "c1"), and never
// something loginctl would read as an option.
func validSessionID(id string) bool {
	if id == "" || len(id) > 64 || id[0] == '-' {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}
