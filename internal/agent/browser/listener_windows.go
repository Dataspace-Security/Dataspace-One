//go:build windows

package browser

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// PipeName is where the native-messaging host connects.
const PipeName = `\\.\pipe\dataspace-dlp-browser`

// EndpointFor names the endpoint for logging. The pipe is machine-wide on
// Windows, so the data directory plays no part in it.
func EndpointFor(string) string { return PipeName }

// HostEndpoints is the one pipe, whatever the host was told.
func HostEndpoints(string) []string { return []string{PipeName} }

// Listen opens the browser channel.
//
// The DACL is the interesting difference from the verdict pipe, and it is
// deliberately weaker: this one grants access to authenticated users, because
// the process on the other end is a browser child process running as the logged-
// in user. There is no way to make that endpoint privileged, so the design
// instead makes it worth nothing to hold -- see the package comment. Nothing
// reachable here reads policy, reads the spool, lowers a verdict, or suppresses
// an event.
//
// DLP-8: who connected is established per connection, as on Unix: the
// client's process id from the pipe (GetNamedPipeClientProcessId), that
// process's token user, and so the account every request on the connection
// is attributed to. A connection whose client cannot be identified is closed
// unserved; the host answers allow, as it does for every failure, and the
// event is not attributed to the service account.
//
// The squatting defence is the same and matters as much: ListenPipe creates the
// first instance with a FILE_CREATE disposition -- FILE_FLAG_FIRST_PIPE_INSTANCE
// semantics -- so the call fails outright if the name is already taken. A
// local user who wins the race at boot would otherwise own the name and answer
// "allow" to every upload the extension asks about. Failing to open is the
// right outcome -- an unavailable browser channel is reported on the next
// heartbeat, and a channel that silently permits everything is not. Dial checks
// the other half: who owns the pipe the host is about to talk to.
//
// Not verified on Windows. This file compiles and vets for windows/amd64 and
// windows/386 on every change and has never been executed. See docs/AGENT.md.
func Listen(dataDir string) (net.Listener, error) {
	_ = filepath.Clean(dataDir)
	ln, err := winio.ListenPipe(PipeName, &winio.PipeConfig{
		// SY: SYSTEM, BA: Administrators, AU: authenticated users. AU is what
		// lets the browser's host process connect at all.
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
		InputBufferSize:    MaxMessageBytes,
		OutputBufferSize:   MaxMessageBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("browser: listen on %s: %w", PipeName, err)
	}
	return &pipeAuthListener{Listener: ln, log: slog.Default()}, nil
}

// pipeAuthListener identifies the client of each pipe connection before
// handing it on (DLP-8).
type pipeAuthListener struct {
	net.Listener
	log *slog.Logger
}

func (l *pipeAuthListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, err := pipeClient(c)
		if err != nil {
			c.Close()
			l.log.Warn("browser connection refused: could not identify the connecting process", "err", err)
			continue
		}
		return &peerConn{Conn: c, peer: peer}, nil
	}
}

// pipeHandle is the OS handle beneath a go-winio pipe connection.
func pipeHandle(c net.Conn) (windows.Handle, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("not a named pipe connection")
	}
	return windows.Handle(f.Fd()), nil
}

// pipeClient is the process on the client end of c and its token user.
//
// The process id is the kernel's; the SID is read from that process's token
// while its connection is still open, so the pid cannot have been reused for
// some other process in between.
func pipeClient(c net.Conn) (Peer, error) {
	h, err := pipeHandle(c)
	if err != nil {
		return Peer{}, err
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(h, &pid); err != nil {
		return Peer{}, fmt.Errorf("GetNamedPipeClientProcessId: %w", err)
	}
	sid, err := processUser(pid)
	if err != nil {
		return Peer{}, err
	}
	return Peer{PID: int32(pid), SID: sid.String()}, nil
}

// processUser is the token user of process pid.
func processUser(pid uint32) (*windows.SID, error) {
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return nil, fmt.Errorf("open token of process %d: %w", pid, err)
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("token user of process %d: %w", pid, err)
	}
	// Copied: tu points into a buffer owned by the token query.
	return tu.User.Sid.Copy()
}

// peerUser names an identified peer's account as DOMAIN\user, the form
// collectors.CurrentUser gives. Resolved on first use, off the accept loop
// (peerConn.Peer); a SID with no name -- a domain controller that is
// unreachable -- is recorded as the SID itself, never as nobody.
func peerUser(p Peer) string {
	if p.SID == "" {
		return ""
	}
	sidNames.Lock()
	name, ok := sidNames.m[p.SID]
	sidNames.Unlock()
	if ok {
		return name
	}
	name = p.SID
	if sid, err := windows.StringToSid(p.SID); err == nil {
		if account, domain, _, err := sid.LookupAccount(""); err == nil && account != "" {
			name = account
			if domain != "" {
				name = domain + `\` + account
			}
			sidNames.Lock()
			sidNames.m[p.SID] = name
			sidNames.Unlock()
		}
	}
	return name
}

var sidNames = struct {
	sync.Mutex
	m map[string]string
}{m: map[string]string{}}

// PipeClientUser names the account (DOMAIN\user) of the process on the
// client end of a pipe connection, from the kernel's client process id and
// that process's token. Used by the agent's other user-facing pipes.
func PipeClientUser(c net.Conn) (string, error) {
	p, err := pipeClient(c)
	if err != nil {
		return "", err
	}
	return peerUser(p), nil
}

// DialTrustedPipe connects to a pipe of the agent's and refuses one owned by
// anybody other than SYSTEM, the Administrators group or this user, as Dial
// does for the browser pipe.
func DialTrustedPipe(name string, timeout time.Duration) (net.Conn, error) {
	c, err := winio.DialPipe(name, &timeout)
	if err != nil {
		return nil, err
	}
	if err := checkPipeOwner(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Dial connects to the agent's browser channel.
//
// The endpoint argument is ignored: the pipe name is machine-wide, and taking
// it from the caller would let anything that can set a command line point the
// host at a pipe of its own choosing.
//
// DLP-8: and it refuses a pipe owned by anybody other than SYSTEM, the
// Administrators group or this user -- the host's half of the squatting
// defence, for a pipe somebody created while the agent was not running.
func Dial(_ string, timeout time.Duration) (net.Conn, error) {
	c, err := winio.DialPipe(PipeName, &timeout)
	if err != nil {
		return nil, err
	}
	if err := checkPipeOwner(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// checkPipeOwner refuses a pipe whose owner is positively someone else. A
// pipe whose owner cannot be read is let through: refusing would turn a
// query this code cannot test on every Windows build into a browser channel
// that is down everywhere, and the listener side already refuses to create
// over a squatted name.
func checkPipeOwner(c net.Conn) error {
	h, err := pipeHandle(c)
	if err != nil {
		return nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil
	}
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && windows.EqualSid(owner, tu.User.Sid) {
		return nil
	}
	return fmt.Errorf("browser: %s is owned by %s, which is neither SYSTEM, the administrators nor this user; "+
		"not sending it anything", PipeName, owner.String())
}
