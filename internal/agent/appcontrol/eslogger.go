package appcontrol

import (
	"encoding/json"
	"os"
	"time"
)

// KillProcess ends a process at once (SIGKILL; TerminateProcess on
// Windows). A disallowed program is not asked to quit: it could refuse.
func KillProcess(pid int32) error {
	p, err := os.FindProcess(int(pid))
	if err != nil {
		return err
	}
	return p.Kill()
}

// eslogger (macOS 13 and later) prints one JSON object per Endpoint Security
// event. For an exec, event.exec.target is the new process image.
type esMessage struct {
	Time  string `json:"time"`
	Event struct {
		Exec *struct {
			Target esProcess `json:"target"`
		} `json:"exec"`
	} `json:"event"`
	Process esProcess `json:"process"`
}

type esProcess struct {
	PPID       int32 `json:"ppid"`
	AuditToken struct {
		PID  int32 `json:"pid"`
		EUID int   `json:"euid"`
	} `json:"audit_token"`
	Executable struct {
		Path string `json:"path"`
	} `json:"executable"`
	StartTime string `json:"start_time"`
}

// ParseESLoggerExec reads one eslogger line; ok is false for anything that
// is not an exec of a program with a path.
func ParseESLoggerExec(line []byte) (Proc, bool) {
	var m esMessage
	if err := json.Unmarshal(line, &m); err != nil || m.Event.Exec == nil {
		return Proc{}, false
	}
	t := m.Event.Exec.Target
	if t.Executable.Path == "" || t.AuditToken.PID <= 0 {
		return Proc{}, false
	}
	p := Proc{PID: t.AuditToken.PID, PPID: t.PPID, Exe: t.Executable.Path, Root: t.AuditToken.EUID == 0}
	if ts, err := time.Parse(time.RFC3339Nano, t.StartTime); err == nil {
		p.Start = ts.UnixNano()
	}
	return p, true
}
