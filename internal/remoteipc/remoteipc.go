// Package remoteipc is the local channel between the agent, which runs as a
// service, and dssone-remote-helper, which runs in the person's own desktop
// session.
//
// Why two processes: a service cannot show a window on, capture or drive a
// desktop it does not belong to -- on Linux it has no X display or Wayland
// session, on Windows it lives in session 0. So the helper is started in each
// person's session (XDG autostart, a per-user Run key, a LaunchAgent) and
// connects here. It shows the consent card, the always-visible banner and the
// screen frame, captures the screen and injects input, and runs the WebRTC
// peer. The agent keeps what needs its identity: it verifies the grant under
// the pinned tenant key, talks to the control plane over mTLS, and decides
// which helper is asked. The helper never sees the control plane, and the
// control plane never sees the helper.
//
// The channel is the same kind of socket the browser channel uses
// (internal/agent/browser): the kernel names the account on the other end, so
// the agent records whose helper answered; the helper refuses an endpoint not
// served by root or by itself.
//
// Framing is one JSON object per line, each at most MaxMessage bytes.
package remoteipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// SocketName is the channel's socket, next to the browser channel's.
const SocketName = "remote.sock"

// PipeName is the channel on Windows.
const PipeName = `\\.\pipe\dataspace-dlp-remote`

// MaxMessage bounds one line. An SDP is a few kilobytes.
const MaxMessage = 256 << 10

// Message types.
const (
	// helper -> agent
	TypeHello   = "hello"
	TypeConsent = "consent"
	TypeAnswer  = "answer"
	TypeReport  = "report"
	// agent -> helper
	TypeOffer  = "offer"
	TypeICE    = "ice"
	TypeSignal = "signal"
	TypeEnd    = "end"
)

// Consent outcomes.
const (
	ConsentAccepted    = "accepted"
	ConsentDenied      = "denied"
	ConsentTimedOut    = "timed_out"
	ConsentUnavailable = "unavailable"
)

// Message is one line either way. Which fields are set depends on Type.
type Message struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id,omitempty"`

	// hello
	Hello *Hello `json:"hello,omitempty"`
	// offer: the grant, already verified by the agent.
	Grant *protocol.RemoteGrant `json:"grant,omitempty"`
	// consent
	Outcome string `json:"outcome,omitempty"`
	// ice
	ICE *protocol.RemoteICEConfig `json:"ice,omitempty"`
	// signal (agent -> helper: the technician's offer or goodbye) and answer
	// (helper -> agent).
	Signal *protocol.RemoteSignal `json:"signal,omitempty"`
	// report: what happened during the session.
	Report *protocol.RemoteStateReport `json:"report,omitempty"`
	// end: why the agent is ending the session.
	Reason string `json:"reason,omitempty"`
}

// Hello is what a helper says it can do.
type Hello struct {
	Version  string `json:"version"`
	Platform string `json:"platform"` // "x11", "wayland", "windows", "darwin"
	Display  string `json:"display,omitempty"`
	// LocalUser is the account the helper itself runs as. Where the channel
	// names the connecting account to the agent (SO_PEERCRED / LOCAL_PEERCRED)
	// this is ignored -- the kernel's word wins. On Windows, where the pipe
	// does not identify the peer yet, the agent checks it against the active
	// desktop session user so a helper planted by another local account is
	// refused rather than handed the grant.
	LocalUser string `json:"local_user,omitempty"`
	// UI is whether it can show the consent card, banner and frame. A helper
	// that cannot is never offered a session: no banner, no session.
	UI bool `json:"ui"`
	// Capture and Input are whether it can see and drive this desktop.
	Capture bool `json:"capture"`
	Input   bool `json:"input"`
	// Why explains a false above, for the agent's log.
	Why string `json:"why,omitempty"`
}

// Conn frames messages over a stream. Send is safe for concurrent use;
// Receive is not.
type Conn struct {
	rw  io.ReadWriteCloser
	r   *bufio.Reader
	wmu sync.Mutex
}

// NewConn wraps a stream.
func NewConn(rw io.ReadWriteCloser) *Conn {
	return &Conn{rw: rw, r: bufio.NewReaderSize(rw, 64<<10)}
}

// ErrTooLarge is a line over MaxMessage.
var ErrTooLarge = errors.New("remoteipc: message too large")

// Send writes one message.
func (c *Conn) Send(m Message) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(raw) > MaxMessage {
		return ErrTooLarge
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.rw.Write(append(raw, '\n'))
	return err
}

// Receive reads one message.
func (c *Conn) Receive() (Message, error) {
	var line []byte
	for {
		chunk, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return Message{}, err
		}
		line = append(line, chunk...)
		if len(line) > MaxMessage {
			return Message{}, ErrTooLarge
		}
		if !isPrefix {
			break
		}
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		return Message{}, fmt.Errorf("remoteipc: malformed message: %w", err)
	}
	return m, nil
}

// Close closes the stream.
func (c *Conn) Close() error { return c.rw.Close() }
