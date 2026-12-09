//go:build darwin

package desktop

import (
	"context"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Sessions is the person at the Mac's screen (owner of /dev/console); a Mac
// shows one session at a time.
func Sessions() []Session {
	out, err := exec.Command("/usr/bin/stat", "-f%Su", "/dev/console").Output()
	if err != nil {
		return nil
	}
	name := strings.TrimSpace(string(out))
	if name == "" || name == "root" || name == "loginwindow" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	uid, _ := strconv.Atoi(u.Uid)
	return []Session{{User: name, UID: uid}}
}

// Command runs argv as the session's person, in their login session.
func (s Session) Command(ctx context.Context, argv ...string) *exec.Cmd {
	args := append([]string{"asuser", strconv.Itoa(s.UID), "/usr/bin/sudo", "-u", s.User}, argv...)
	return exec.CommandContext(ctx, "/bin/launchctl", args...) // #nosec G204 -- fixed programs run as the session's own user
}

var execPathRe = regexp.MustCompile(`"?LSExecutablePath"?\s*=\s*"([^"]+)"`)

// Foreground is the executable of the app in front, from lsappinfo (built
// in; needs no Accessibility or Automation permission).
func Foreground([]string) string {
	run := func(args ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/bin/lsappinfo", args...).Output() // #nosec G204 -- a fixed program
		if err != nil {
			return ""
		}
		return string(out)
	}
	front := strings.TrimSpace(run("front"))
	if front == "" {
		return ""
	}
	if m := execPathRe.FindStringSubmatch(run("info", "-only", "executablepath", front)); m != nil {
		return exeName(m[1])
	}
	return ""
}
