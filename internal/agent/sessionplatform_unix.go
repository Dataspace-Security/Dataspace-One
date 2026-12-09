//go:build linux || darwin

package agent

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strconv"

	"github.com/dataspace-security/dssone/internal/desktop"
)

// unixSessions is the session watcher's platform on Linux and macOS: the
// people signed in to a desktop (one session per account, keyed by uid,
// which is also what the session socket's kernel credentials give), and
// starting the helper in a session.
//
// Linux starts `dssone-agent session` as the person, in their session.
// macOS asks launchd to (re)start the LaunchAgent in their GUI domain.
type unixSessions struct{ exe string }

func newUnixSessions() unixSessions {
	exe, err := os.Executable()
	if err != nil {
		exe = "/usr/bin/dssone-agent"
	}
	return unixSessions{exe: exe}
}

func (u unixSessions) Active() ([]userSession, error) {
	var out []userSession
	for _, s := range desktop.Sessions() {
		out = append(out, userSession{ID: uint32(s.UID), User: s.User}) // #nosec G115 -- a uid
	}
	return out, nil
}

func (u unixSessions) Launch(id uint32) error {
	if runtime.GOOS == "darwin" {
		return launchctlKickstart(id)
	}
	for _, s := range desktop.Sessions() {
		if uint32(s.UID) != id { // #nosec G115 -- a uid
			continue
		}
		cmd := s.Command(context.Background(), u.exe, "session")
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait() }() // reap it; it runs for the session's life
		return nil
	}
	return errors.New("the session has ended")
}

// launchctlKickstart restarts the session LaunchAgent in a person's GUI
// domain (macOS).
func launchctlKickstart(uid uint32) error {
	return runLaunchctl("kickstart", "-k", "gui/"+strconv.FormatUint(uint64(uid), 10)+"/com.dataspace.dssone.session")
}
