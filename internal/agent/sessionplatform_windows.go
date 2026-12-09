//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winSessions lists active desktop sessions and starts dssone-session in
// one, as the person signed in to it. The service (SYSTEM) holds the
// privilege WTSQueryUserToken needs.
//
// Not verified on Windows: this compiles and vets for windows/amd64 and 386
// on every change. See docs/AGENT.md.
type winSessions struct{ helper string }

// newWinSessions finds dssone-session.exe beside the agent; ok is false when
// it is not installed there.
func newWinSessions() (winSessions, bool) {
	exe, err := os.Executable()
	if err != nil {
		return winSessions{}, false
	}
	helper := filepath.Join(filepath.Dir(exe), "dssone-session.exe")
	if _, err := os.Stat(helper); err != nil {
		return winSessions{}, false
	}
	return winSessions{helper: helper}, true
}

func (w winSessions) Active() ([]userSession, error) {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &n); err != nil {
		return nil, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	var out []userSession
	for _, s := range unsafe.Slice(info, n) {
		if s.SessionID == 0 || s.State != windows.WTSActive {
			continue
		}
		user, ok := sessionUser(s.SessionID)
		if !ok {
			continue // a session with nobody signed in (the logon screen)
		}
		out = append(out, userSession{ID: s.SessionID, User: user})
	}
	return out, nil
}

// sessionUser is DOMAIN\user of the person signed in to session id.
func sessionUser(id uint32) (string, bool) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil {
		return "", false
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", false
	}
	account, domain, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return tu.User.Sid.String(), true
	}
	if domain != "" {
		return domain + `\` + account, true
	}
	return account, true
}

func (w winSessions) Launch(id uint32) error {
	if w.helper == "" {
		return errors.New("dssone-session.exe is not installed beside the agent")
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	app, err := windows.UTF16PtrFromString(w.helper)
	if err != nil {
		return err
	}
	cmd, err := windows.UTF16PtrFromString(`"` + w.helper + `"`)
	if err != nil {
		return err
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(w.helper))
	si := windows.StartupInfo{Desktop: desktop}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false,
		windows.CREATE_UNICODE_ENVIRONMENT, env, dir, &si, &pi); err != nil {
		return err
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}

// pipeClientSession is the session of the process on the client end of a
// pipe connection, from the kernel's client process id.
func pipeClientSession(c interface{ Fd() uintptr }) (uint32, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(c.Fd()), &pid); err != nil {
		return 0, err
	}
	var sid uint32
	if err := windows.ProcessIdToSessionId(pid, &sid); err != nil {
		return 0, err
	}
	return sid, nil
}

// serviceSession reports whether this process is in session 0, as a
// service is.
func serviceSession() bool {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil {
		return false
	}
	return sid == 0
}
