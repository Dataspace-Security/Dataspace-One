package appcontrol

import (
	"strconv"
	"strings"
)

// Proc is one running process as the launch monitor sees it.
type Proc struct {
	PID  int32
	PPID int32
	// Exe is the executable's full path; empty when it cannot be read
	// (a kernel thread, a process of another session the agent cannot open).
	Exe string
	// User is the account it runs as.
	User string
	// Root: runs as root / SYSTEM.
	Root bool
	// Elevated: Windows only, an elevated (administrator) token held by an
	// account that is not a service account.
	Elevated bool
	// Start distinguishes a reused PID from the same process.
	Start int64
}

// ParsePS reads `ps -axww -o pid=,ppid=,uid=,user=,comm=` as the macOS
// monitor runs it; comm is the executable's full path on macOS.
// atoi32 parses a decimal that must fit an int32 (a pid, a uid): a larger
// value is an error rather than a number that wraps.
func atoi32(s string) (int32, error) {
	n, err := strconv.ParseInt(s, 10, 32)
	return int32(n), err
}

func ParsePS(out string) []Proc {
	var procs []Proc
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		pid, err1 := atoi32(f[0])
		ppid, err2 := atoi32(f[1])
		uid, err3 := atoi32(f[2])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		// The path may contain spaces: everything after the user column.
		rest := line
		for i := 0; i < 4; i++ {
			rest = strings.TrimLeft(rest, " \t")
			if j := strings.IndexAny(rest, " \t"); j >= 0 {
				rest = rest[j:]
			}
		}
		exe := strings.TrimSpace(rest)
		if !strings.HasPrefix(exe, "/") {
			exe = ""
		}
		procs = append(procs, Proc{PID: pid, PPID: ppid, User: f[3], Root: uid == 0, Exe: exe})
	}
	return procs
}

// ParseProcStat reads the parent pid and start time (in clock ticks since
// boot) from /proc/<pid>/stat. The command name is in parentheses and may
// contain anything, so fields are counted from the last ')'.
func ParseProcStat(stat string) (ppid int32, start int64, ok bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, 0, false
	}
	f := strings.Fields(stat[i+1:])
	// f[0] is state (field 3); ppid is field 4, starttime field 22.
	if len(f) < 20 {
		return 0, 0, false
	}
	p, err := atoi32(f[1])
	if err != nil {
		return 0, 0, false
	}
	s, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return p, s, true
}
