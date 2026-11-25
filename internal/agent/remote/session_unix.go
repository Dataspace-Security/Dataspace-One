//go:build linux || darwin

package remote

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// ActiveSessionUser reports the account signed in to the machine's active
// desktop session: the owner of the console, which is who is at the screen --
// and the one whose helper a remote session should reach. Not the service
// account the agent runs as; that is nobody, and a console it does not own.
// ok is false when there is no console, it is root's, or it has no name, and
// then the helper channel is left open to every local user as before.
func ActiveSessionUser() (string, bool) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return "", false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return "", false
	}
	u, err := user.LookupId(strconv.Itoa(int(st.Uid)))
	if err != nil {
		return "", false
	}
	return u.Username, true
}
