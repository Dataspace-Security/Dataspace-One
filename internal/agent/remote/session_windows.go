//go:build windows

package remote

import (
	"errors"
	"net"

	"golang.org/x/sys/windows"
)

// DefaultSessions is the OS's word on desktop sessions here: the helper
// pipe's client process, by the session Windows says it runs in, against the
// session attached to the console.
//
// Not verified on Windows: compiles and vets, and its decision logic is
// unit-tested through WindowsSessions with a fake. See docs/AGENT.md.
func DefaultSessions() Sessions { return WindowsSessions{API: win32{}} }

type win32 struct{}

// PipeClientPID implements WindowsAPI. The helper channel is a go-winio
// pipe, whose connection exposes its handle.
func (win32) PipeClientPID(c net.Conn) (uint32, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("not a named pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return 0, err
	}
	return pid, nil
}

// ProcessSessionID implements WindowsAPI.
func (win32) ProcessSessionID(pid uint32) (uint32, error) {
	var sid uint32
	if err := windows.ProcessIdToSessionId(pid, &sid); err != nil {
		return 0, err
	}
	return sid, nil
}

// ActiveConsoleSessionID implements WindowsAPI.
func (win32) ActiveConsoleSessionID() uint32 { return windows.WTSGetActiveConsoleSessionId() }

// ProcessUser implements WindowsAPI.
func (win32) ProcessUser(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	name, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String(), nil
	}
	if domain != "" {
		return domain + `\` + name, nil
	}
	return name, nil
}
