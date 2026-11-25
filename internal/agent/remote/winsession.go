package remote

import (
	"fmt"
	"net"
	"strconv"
)

// WindowsAPI is the part of Windows the Windows check reads. The real one is
// in session_windows.go; this file has no build tag so the decision runs,
// with a fake, on any OS.
type WindowsAPI interface {
	// PipeClientPID is the process on the far end of the named pipe c
	// (GetNamedPipeClientProcessId).
	PipeClientPID(c net.Conn) (uint32, error)
	// ProcessSessionID is the session a process runs in
	// (ProcessIdToSessionId).
	ProcessSessionID(pid uint32) (uint32, error)
	// ActiveConsoleSessionID is the session attached to the physical
	// console (WTSGetActiveConsoleSessionId); NoConsoleSession when none.
	ActiveConsoleSessionID() uint32
	// ProcessUser is the account a process runs as, DOMAIN\name, for the
	// log and the report. Never compared.
	ProcessUser(pid uint32) (string, error)
}

// NoConsoleSession is WTSGetActiveConsoleSessionId's "no session attached".
const NoConsoleSession = 0xFFFFFFFF

// WindowsSessions is Sessions on Windows: the helper's pipe client process
// must run in the session attached to the console. The OS reports the
// session from the pipe itself; nothing the helper says about itself (the
// hello's local_user) is believed.
type WindowsSessions struct {
	API WindowsAPI
}

func windowsKey(id uint32) string { return "session:" + strconv.FormatUint(uint64(id), 10) }

// Active implements Sessions.
func (w WindowsSessions) Active() (Session, error) {
	if w.API == nil {
		return Session{}, ErrSessionSourceUnavailable
	}
	id := w.API.ActiveConsoleSessionID()
	// Session 0 is services; no one sits at it.
	if id == NoConsoleSession || id == 0 {
		return Session{}, ErrNoActiveSession
	}
	return Session{Key: windowsKey(id)}, nil
}

// PeerOf implements Sessions.
func (w WindowsSessions) PeerOf(c net.Conn) (Session, error) {
	if w.API == nil {
		return Session{}, ErrSessionSourceUnavailable
	}
	pid, err := w.API.PipeClientPID(c)
	if err != nil {
		return Session{}, fmt.Errorf("pipe client process: %w", err)
	}
	if pid == 0 {
		return Session{}, fmt.Errorf("pipe client process unknown")
	}
	sid, err := w.API.ProcessSessionID(pid)
	if err != nil {
		return Session{}, fmt.Errorf("session of process %d: %w", pid, err)
	}
	user, err := w.API.ProcessUser(pid)
	if err != nil || user == "" {
		user = "pid:" + strconv.FormatUint(uint64(pid), 10)
	}
	return Session{Key: windowsKey(sid), User: user}, nil
}
