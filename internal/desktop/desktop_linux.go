//go:build linux

package desktop

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Sessions lists the people signed in to a graphical desktop: one session
// per account, found from a process they own whose environment names a
// display (X11 or Wayland).
func Sessions() []Session {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	seen := map[int]bool{}
	var out []Session
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		fi, err := os.Stat(filepath.Join("/proc", e.Name()))
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid < 1000 || st.Uid == 65534 || seen[int(st.Uid)] {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "environ"))
		if err != nil {
			continue
		}
		env, display := keepSessionEnv(bytes.Split(raw, []byte{0}))
		if !display {
			continue
		}
		u, err := user.LookupId(strconv.Itoa(int(st.Uid)))
		if err != nil {
			continue
		}
		seen[int(st.Uid)] = true
		out = append(out, Session{User: u.Username, UID: int(st.Uid), Env: env})
	}
	return out
}

// Command runs argv as the session's person, in their session (runuser,
// with the session's environment).
func (s Session) Command(ctx context.Context, argv ...string) *exec.Cmd {
	args := append([]string{"-u", s.User, "--", "env"}, s.Env...)
	args = append(args, argv...)
	return exec.CommandContext(ctx, "/usr/sbin/runuser", args...) // #nosec G204 -- fixed programs run as the session's own user
}

// Foreground is the executable of the window with input focus in this
// session, or "" where it cannot be told (a Wayland desktop with no X
// display: Wayland does not say). Read with xprop, from the window manager's
// _NET_ACTIVE_WINDOW and the window's _NET_WM_PID.
func Foreground(env []string) string {
	if _, err := lookPath("xprop"); err != nil {
		return ""
	}
	display := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "DISPLAY="); ok {
			display = v
		}
	}
	if display == "" {
		return ""
	}
	run := func(args ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "xprop", args...) // #nosec G204 -- a fixed program
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return string(out)
	}
	win := lastField(run("-root", "_NET_ACTIVE_WINDOW"))
	if win == "" || win == "0x0" {
		return ""
	}
	pid, err := strconv.Atoi(lastField(run("-id", win, "_NET_WM_PID")))
	if err != nil || pid <= 0 {
		return ""
	}
	exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		if comm, cerr := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); cerr == nil {
			return strings.TrimSpace(string(comm))
		}
		return ""
	}
	return exeName(exe)
}

// lastField is the value at the end of an xprop line
// ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007" -> "0x3a00007").
func lastField(s string) string {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) == 0 || strings.Contains(s, "not found") || strings.Contains(s, "no such") {
		return ""
	}
	return strings.TrimSuffix(f[len(f)-1], ",")
}
