//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// desktopSession is a person's graphical session, as root finds it: the
// account and the environment a window needs to appear there.
type desktopSession struct {
	user string
	uid  int
	env  []string
}

// findDesktop finds a signed-in person's graphical session: a process they
// own whose environment names a display (X11 or Wayland).
func findDesktop() (desktopSession, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return desktopSession{}, errNoDesktop
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fi, err := os.Stat(filepath.Join("/proc", e.Name()))
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid < 1000 || st.Uid == 65534 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
		if err != nil {
			continue
		}
		var env []string
		display := false
		for _, kv := range bytes.Split(raw, []byte{0}) {
			s := string(kv)
			for _, k := range []string{"DISPLAY=", "WAYLAND_DISPLAY=", "XAUTHORITY=", "XDG_RUNTIME_DIR=", "DBUS_SESSION_BUS_ADDRESS="} {
				if strings.HasPrefix(s, k) {
					env = append(env, s)
					display = display || k == "DISPLAY=" || k == "WAYLAND_DISPLAY="
				}
			}
		}
		if !display {
			continue
		}
		u, err := user.LookupId(strconv.Itoa(int(st.Uid)))
		if err != nil {
			continue
		}
		return desktopSession{user: u.Username, uid: int(st.Uid), env: env}, nil
	}
	return desktopSession{}, errNoDesktop
}

// dialog runs zenity or kdialog; as is the person to run it as (root asks
// in their session), "" for this process.
func dialog(as *desktopSession, ask bool, title, text string) (string, error) {
	var cmds [][]string
	if ask {
		cmds = [][]string{
			{"zenity", "--entry", "--title=" + title, "--text=" + text, "--width=520", "--timeout=600"},
			{"kdialog", "--title", title, "--inputbox", text},
		}
	} else {
		cmds = [][]string{
			{"zenity", "--info", "--title=" + title, "--text=" + text, "--width=420"},
			{"kdialog", "--title", title, "--msgbox", text},
		}
	}
	for _, c := range cmds {
		path, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		var cmd *exec.Cmd
		if as != nil {
			argv := append([]string{"-u", as.user, "--", "env"}, as.env...)
			argv = append(argv, path)
			argv = append(argv, c[1:]...)
			cmd = exec.Command("/usr/sbin/runuser", argv...) // #nosec G204 -- a fixed dialog program run as the session's own user
		} else {
			cmd = exec.Command(path, c[1:]...) // #nosec G204 -- a fixed dialog program
		}
		out, err := cmd.Output()
		if err != nil {
			return "", errors.New("cancelled")
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", errors.New("no dialog program (zenity or kdialog) is installed")
}

func askConsoleUser(title, text string) (string, error) {
	s, err := findDesktop()
	if err != nil {
		return "", err
	}
	return dialog(&s, true, title, text)
}

func tellConsoleUser(title, text string) error {
	s, err := findDesktop()
	if err != nil {
		return err
	}
	_, err = dialog(&s, false, title, text)
	return err
}

func askSelf(title, text string) (string, error) { return dialog(nil, true, title, text) }

func tellSelf(title, text string) error {
	_, err := dialog(nil, false, title, text)
	return err
}

// installAsAdmin runs `install -token-stdin` as root through the desktop's
// administrator prompt (pkexec), with the code on standard input.
func installAsAdmin(code string) error {
	pk, err := exec.LookPath("pkexec")
	if err != nil {
		return errors.New("this system has no administrator prompt (pkexec)")
	}
	cmd := exec.Command(pk, executable(), "install", "-token-stdin") // #nosec G204 -- this agent's own binary
	cmd.Stdin = strings.NewReader(code + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return fmt.Errorf("%s", lines[len(lines)-1])
	}
	return nil
}
