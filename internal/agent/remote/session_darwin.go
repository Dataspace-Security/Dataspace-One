//go:build darwin

package remote

import (
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// DefaultSessions is the OS's word on desktop sessions here: on macOS the
// login window hands /dev/console to the user signed in at the screen and
// takes it back (root) when nobody is, so its owner is the console user. A
// console owned by root is nobody signed in, and refused. The helper's uid
// is the kernel's (LOCAL_PEERCRED).
func DefaultSessions() Sessions { return consoleOwner{} }

type consoleOwner struct{}

// Active implements Sessions.
func (consoleOwner) Active() (Session, error) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return Session{}, ErrSessionSourceUnavailable
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Session{}, ErrSessionSourceUnavailable
	}
	if st.Uid == 0 {
		return Session{}, ErrNoActiveSession
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)
	name := ""
	if u, err := user.LookupId(uid); err == nil {
		name = u.Username
	}
	return Session{Key: "uid:" + uid, User: name}, nil
}

// PeerOf implements Sessions.
func (consoleOwner) PeerOf(c net.Conn) (Session, error) { return LogindSessions{}.PeerOf(c) }
