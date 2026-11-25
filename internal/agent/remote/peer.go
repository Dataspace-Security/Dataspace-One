package remote

import (
	"errors"
	"fmt"
	"net"
)

// Who is on the far end of the helper channel.
//
// The channel hands a verified session grant and the WebRTC description to
// whichever helper the agent picks, so a helper is only accepted when the
// operating system -- never the helper -- says its process belongs to the
// graphical session active at the machine's console right now. Default-deny:
// a lookup that fails, no active graphical session, a peer the OS cannot
// name, or any mismatch refuses the helper.
//
// The lookups sit behind Sessions so that every refusal path runs, with a
// fake, on any OS: LogindSessions (Linux, org.freedesktop.login1) and
// WindowsSessions (the pipe client's session against the active console
// session) hold the decision logic and take their own small OS interfaces.

// Reasons a helper is refused.
var (
	// ErrSessionSourceUnavailable: the OS could not be asked who is at the
	// console (logind not running, a lookup that failed).
	ErrSessionSourceUnavailable = errors.New("remote: the active desktop session cannot be established")
	// ErrNoActiveSession: nobody is signed in to a graphical session at the
	// console (a login screen, a headless machine, a remote-only session).
	ErrNoActiveSession = errors.New("remote: no active graphical session at the console")
	// ErrPeerUnknown: the OS did not identify the helper's process.
	ErrPeerUnknown = errors.New("remote: the helper's process could not be identified")
	// ErrPeerMismatch: the helper is not in the active session.
	ErrPeerMismatch = errors.New("remote: the helper is not in the active desktop session")
)

// Session is what the OS says about one desktop session, closely enough to
// compare two.
type Session struct {
	// Key is what is compared: the account's uid on Linux and macOS
	// ("uid:1000"), the session id on Windows ("session:2"). Empty is never
	// a match.
	Key string
	// User is the account name, for the log and the report to the control
	// plane. Never what is compared.
	User string
}

// Sessions is the OS's word on desktop sessions.
type Sessions interface {
	// Active is the graphical session active at the console. It returns
	// ErrNoActiveSession when there is none, and ErrSessionSourceUnavailable
	// (wrapped) when the OS could not be asked.
	Active() (Session, error)
	// PeerOf is the session the process on the far end of c belongs to.
	PeerOf(c net.Conn) (Session, error)
}

// VerifyPeer decides whether the helper on c may be asked: its process must
// be in the active graphical session. It returns the account name to
// attribute the helper to, or why not. A nil Sessions refuses everything.
func VerifyPeer(s Sessions, c net.Conn) (string, error) {
	if s == nil {
		return "", ErrSessionSourceUnavailable
	}
	active, err := s.Active()
	if err != nil {
		return "", err
	}
	if active.Key == "" {
		return "", ErrNoActiveSession
	}
	peer, err := s.PeerOf(c)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPeerUnknown, err)
	}
	if peer.Key == "" {
		return "", ErrPeerUnknown
	}
	if peer.Key != active.Key {
		return "", ErrPeerMismatch
	}
	if active.User != "" {
		return active.User, nil
	}
	if peer.User != "" {
		return peer.User, nil
	}
	return active.Key, nil
}
