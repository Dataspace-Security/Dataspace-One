//go:build linux

package throttle

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// processNice is the agent's nice value: one notch below the default.
const processNice = 5

// lowerProcessPriority sets every thread of the process to processNice.
// Linux's setpriority with PRIO_PROCESS acts on one thread (a thread id), not
// the whole process, so each existing thread is set; threads the runtime
// starts later are cloned from these and inherit it. A thread already nicer
// than processNice is left alone: raising priority is not ours to do.
func lowerProcessPriority() error {
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return err
	}
	var first error
	for _, t := range tasks {
		tid, err := strconv.Atoi(t.Name())
		if err != nil {
			continue
		}
		// The raw syscall answers 20 - nice.
		if raw, err := unix.Getpriority(unix.PRIO_PROCESS, tid); err == nil && 20-raw >= processNice {
			continue
		}
		if err := unix.Setpriority(unix.PRIO_PROCESS, tid, processNice); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// ioprio_set(2) constants: who = this thread, class idle. An idle-class
// thread gets disk time only when nobody else wants it.
const (
	ioprioWhoProcess = 1
	ioprioClassIdle  = 3
	ioprioClassShift = 13
)

// enterBackground puts the calling thread at nice 19 and in the idle I/O
// class. Both act on the calling thread only, which is the point: the caller
// is locked to it (RunInBackground).
func enterBackground() error {
	err := unix.Setpriority(unix.PRIO_PROCESS, 0, 19)
	if _, _, e := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, 0,
		ioprioClassIdle<<ioprioClassShift); e != 0 && err == nil {
		err = e
	}
	return err
}

// idleTime asks systemd-logind how long the local graphical or console user
// has been idle. logind keeps an idle hint per session: desktop environments
// set it from input, and for a text console logind derives it from the
// terminal's last input. The most recently active local user session counts.
// No local user session at all is a machine nobody is using: idle.
func idleTime() (time.Duration, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "loginctl", "list-sessions", "--no-legend").Output()
	if err != nil {
		return 0, false
	}
	least, any := time.Duration(-1), false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		props, err := exec.CommandContext(ctx, "loginctl", "show-session", fields[0], // #nosec G204 -- a fixed program; the session id is a token from loginctl's own listing
			"-p", "Class", "-p", "Active", "-p", "Remote", "-p", "IdleHint", "-p", "IdleSinceHint").Output()
		if err != nil {
			continue
		}
		idle, ok := sessionIdle(string(props), time.Now())
		if !ok {
			continue
		}
		any = true
		if least < 0 || idle < least {
			least = idle
		}
	}
	if !any {
		return 24 * time.Hour, true
	}
	return least, true
}

// sessionIdle reads one `loginctl show-session` answer. ok is false for a
// session that is not a local, active user session.
func sessionIdle(props string, now time.Time) (time.Duration, bool) {
	kv := map[string]string{}
	for _, line := range strings.Split(props, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	if kv["Class"] != "user" || kv["Active"] != "yes" || kv["Remote"] == "yes" {
		return 0, false
	}
	if kv["IdleHint"] != "yes" {
		return 0, true
	}
	// IdleSinceHint is microseconds since the epoch; 0 when never set.
	us, err := strconv.ParseInt(kv["IdleSinceHint"], 10, 64)
	if err != nil || us <= 0 {
		return 24 * time.Hour, true
	}
	return max(0, now.Sub(time.UnixMicro(us))), true
}

// metered asks NetworkManager whether the primary connection is metered.
// NMMetered: 1 yes, 3 guessed yes (a phone's hotspot, recognised by its
// vendor element), 2 and 4 no, 0 unknown. A machine without NetworkManager
// (most servers) answers unknown: not metered.
func metered(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "busctl", "--system", "get-property",
		"org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
		"org.freedesktop.NetworkManager", "Metered").Output()
	if err != nil {
		return false
	}
	return nmMetered(string(out))
}

// nmMetered reads busctl's "u 1" answer.
func nmMetered(out string) bool {
	f := strings.Fields(out)
	if len(f) != 2 || f[0] != "u" {
		return false
	}
	return f[1] == "1" || f[1] == "3"
}
