// Package remote is the agent's half of remote connect: it verifies a
// session grant, puts the question to the person through the helper in their
// desktop session, and relays the WebRTC descriptions and what happened
// between that helper and the control plane.
//
// The agent never sees the screen and never runs the WebRTC peer: the helper
// does (cmd/dssone-remote-helper, internal/remoteipc). What the agent keeps is
// what needs its identity -- the pinned tenant key the grant is verified
// under, and the mTLS connection to the control plane.
//
// Fail-safe, the opposite of the DLP core's fail-open: anything in doubt ends
// the session. A grant that does not verify, has expired or names another
// device is refused; no helper able to show the banner means no session; no
// answer within the minute is a refusal.
package remote

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/remoteipc"
)

// API is the control plane, as *client.Client provides it.
type API interface {
	RemoteState(ctx context.Context, sessionID string, rep protocol.RemoteStateReport) (protocol.RemoteStateAnswer, error)
	RemoteSignals(ctx context.Context, sessionID string, after int64) (protocol.RemoteSignalBatch, error)
	PostRemoteSignal(ctx context.Context, sessionID string, sig protocol.RemoteSignal) error
	RemoteICE(ctx context.Context, sessionID string) (protocol.RemoteICEConfig, error)
}

// Options configure a Manager.
type Options struct {
	DeviceID string
	// Pinned is the tenant signing key pinned at enrolment.
	Pinned ed25519.PublicKey
	// API returns the current client; it is replaced on certificate renewal.
	API func() API
	Log *slog.Logger
	Now func() time.Time
	// ConsentTimeout overrides protocol.RemoteConsentTimeout. Tests only.
	ConsentTimeout time.Duration
	// ActiveSessionUser reports the user signed in to the active desktop
	// session. When it is set and names someone, a helper that connects as a
	// different local user is refused: the helper channel is what hands a
	// verified session grant and the WebRTC description to the desktop, and
	// a helper planted by another account on the machine must not be the one
	// asked. Where the channel names its peer to the kernel (a unix socket,
	// SO_PEERCRED / LOCAL_PEERCRED) that word is what is checked; on Windows
	// the pipe does not identify the peer, so the helper tells the agent the
	// account it runs as and it is checked against this. nil, or one that
	// reports nobody, keeps the channel open to every local user as before.
	ActiveSessionUser func() (string, bool)
}

// Manager runs remote sessions on this device.
type Manager struct {
	opt Options

	mu       sync.Mutex
	helpers  []*helper
	sessions map[string]bool
}

// New builds a manager.
func New(opt Options) *Manager {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.ConsentTimeout <= 0 {
		opt.ConsentTimeout = protocol.RemoteConsentTimeout
	}
	return &Manager{opt: opt, sessions: map[string]bool{}}
}

// helper is one connected desktop-session helper.
type helper struct {
	conn      *remoteipc.Conn
	user      string
	hello     remoteipc.Hello
	connected time.Time
	closed    chan struct{}

	mu    sync.Mutex
	busy  string
	inbox chan remoteipc.Message
}

// Serve accepts helper connections until ctx ends or ln fails.
func (m *Manager) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go m.serveHelper(ctx, c)
	}
}

func (m *Manager) serveHelper(ctx context.Context, c net.Conn) {
	conn := remoteipc.NewConn(c)
	defer conn.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := conn.Receive()
	if err != nil || first.Type != remoteipc.TypeHello || first.Hello == nil {
		m.opt.Log.Debug("remote helper did not say hello", "err", err)
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	h := &helper{conn: conn, hello: *first.Hello, connected: m.opt.Now(), closed: make(chan struct{})}
	// Whose helper is this: the kernel's word, where the channel names its
	// peer, else the account the helper told us it runs as. The helper's own
	// claim is the fallback, not the source -- on a unix socket the kernel's
	// word is unspoofable, and it is what a connection is attributed to.
	if peer, ok := browser.PeerOf(c); ok {
		h.user = peer.User
	} else {
		h.user = strings.TrimSpace(first.Hello.LocalUser)
	}
	if !m.helperIsExpected(h.user) {
		m.opt.Log.Warn("refused a remote helper that is not the active desktop session user",
			"claimed", h.user)
		return
	}
	m.mu.Lock()
	m.helpers = append(m.helpers, h)
	m.mu.Unlock()
	m.opt.Log.Info("remote helper connected", "user", h.user, "platform", h.hello.Platform,
		"ui", h.hello.UI, "capture", h.hello.Capture, "input", h.hello.Input, "why", h.hello.Why)

	defer func() {
		close(h.closed)
		m.mu.Lock()
		for i, x := range m.helpers {
			if x == h {
				m.helpers = append(m.helpers[:i], m.helpers[i+1:]...)
				break
			}
		}
		m.mu.Unlock()
	}()
	for {
		msg, err := conn.Receive()
		if err != nil {
			return
		}
		h.mu.Lock()
		inbox, busy := h.inbox, h.busy
		h.mu.Unlock()
		if inbox == nil || msg.SessionID != busy {
			continue
		}
		select {
		case inbox <- msg:
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
			// The session has stopped listening; never hold the channel up.
		}
	}
}

// helperIsExpected reports whether a helper connected as user is the one a
// session may be offered to: the user signed in to the active desktop
// session, where that user is known. Where the active session user cannot be
// established -- or where the caller does not ask (ActiveSessionUser unset,
// tests) -- the channel stays open to every local user, as before.
//
// The check matters on Windows, where the helper pipe does not name its peer:
// an unbound named pipe anyone can reach is worth the grant and the WebRTC
// description it is handed, so a helper planted by another local account must
// not be the one asked. On a unix socket the kernel already named the
// connection (SO_PEERCRED / LOCAL_PEERCRED), and the check is a belt beside
// that suspender: it also refuses a helper that is not at the screen.
func (m *Manager) helperIsExpected(user string) bool {
	if m.opt.ActiveSessionUser == nil {
		return true
	}
	active, ok := m.opt.ActiveSessionUser()
	if !ok || active == "" {
		return true
	}
	if user == "" {
		return false
	}
	return strings.EqualFold(user, active)
}

// pick chooses the helper to ask: one that can show the banner and capture
// the screen, not already in a session, connected most recently. A desktop
// session's helper connects at sign-in, so the most recent is the person who
// signed in last -- on a single-seat machine, the person at it.
func (m *Manager) pick(sessionID string) *helper {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best *helper
	for _, h := range m.helpers {
		if !h.hello.UI || !h.hello.Capture {
			continue
		}
		h.mu.Lock()
		free := h.busy == ""
		h.mu.Unlock()
		if free && (best == nil || h.connected.After(best.connected)) {
			best = h
		}
	}
	if best != nil {
		best.mu.Lock()
		best.busy = sessionID
		best.inbox = make(chan remoteipc.Message, 16)
		best.mu.Unlock()
	}
	return best
}

func (h *helper) release() {
	h.mu.Lock()
	h.busy = ""
	h.inbox = nil
	h.mu.Unlock()
}

// Helpers reports how many helpers are connected, for the heartbeat and tests.
func (m *Manager) Helpers() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.helpers)
}

// Offer handles a remote_session command: verify the grant and start the
// session in the background. The command is answered at once; the session
// reports its progress through its own calls.
func (m *Manager) Offer(ctx context.Context, payload json.RawMessage) error {
	var signed protocol.SignedRemoteGrant
	if err := json.Unmarshal(payload, &signed); err != nil {
		return errors.New("malformed remote session payload")
	}
	g, err := signed.Open(m.opt.Pinned, m.opt.DeviceID, m.opt.Now())
	if err != nil {
		// Logged without the payload: there is nothing secret in a grant, but
		// nothing in it is trustworthy either until it verifies.
		m.opt.Log.Warn("refused a remote session grant", "err", err)
		return fmt.Errorf("remote session refused: %w", err)
	}
	m.mu.Lock()
	if m.sessions[g.SessionID] {
		m.mu.Unlock()
		return nil
	}
	m.sessions[g.SessionID] = true
	m.mu.Unlock()
	go m.run(context.WithoutCancel(ctx), g)
	return nil
}

func (m *Manager) api() API { return m.opt.API() }

// report tells the control plane, retrying a transient failure briefly. It
// returns the conflict when the session is no longer where the device
// thought.
func (m *Manager) report(ctx context.Context, id string, rep protocol.RemoteStateReport) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		ans, err := m.api().RemoteState(ctx, id, rep)
		if err == nil {
			return ans.State, nil
		}
		var conflict *client.RemoteConflictError
		if errors.As(err, &conflict) || errors.Is(err, client.ErrRemoteGone) || errors.Is(err, client.ErrUnauthorized) {
			return "", err
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return "", lastErr
}

// run is one session, start to end.
func (m *Manager) run(ctx context.Context, g protocol.RemoteGrant) {
	id := g.SessionID
	log := m.opt.Log.With("session_id", id)
	ctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	defer func() {
		m.mu.Lock()
		delete(m.sessions, id)
		m.mu.Unlock()
	}()

	if !m.opt.Now().Before(g.PromptBy) {
		log.Info("remote session arrived after its prompt deadline; not asking")
		_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "expired"})
		return
	}
	h := m.pick(id)
	if h == nil {
		log.Info("remote session refused: no desktop session can show the consent card and banner")
		_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "no_desktop_session"})
		return
	}
	defer h.release()
	h.mu.Lock()
	inbox := h.inbox
	h.mu.Unlock()
	end := func(reason string) {
		_ = h.conn.Send(remoteipc.Message{Type: remoteipc.TypeEnd, SessionID: id, Reason: reason})
	}

	if !g.Unattended {
		if _, err := m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStatePrompted, LocalUser: h.user}); err != nil {
			log.Info("remote session no longer wanted before the prompt", "err", err)
			return
		}
	}
	if err := h.conn.Send(remoteipc.Message{Type: remoteipc.TypeOffer, SessionID: id, Grant: &g}); err != nil {
		_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "helper_exited"})
		return
	}

	if g.Unattended {
		if _, err := m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateAccepted, LocalUser: h.user}); err != nil {
			end("cancelled")
			return
		}
	} else {
		outcome := m.awaitConsent(ctx, h, inbox)
		switch outcome {
		case remoteipc.ConsentAccepted:
			if _, err := m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateAccepted, LocalUser: h.user}); err != nil {
				// Cancelled, or the server's own clock ran out first.
				log.Info("remote session accepted too late", "err", err)
				end("cancelled")
				return
			}
		case remoteipc.ConsentDenied:
			_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateDenied, LocalUser: h.user})
			return
		case remoteipc.ConsentUnavailable:
			_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "no_desktop_session"})
			return
		default:
			// No answer is a refusal. The helper is told to take the card
			// down in case it is still showing it.
			end("timed_out")
			_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateTimedOut, LocalUser: h.user})
			return
		}
	}

	ice, err := m.api().RemoteICE(ctx, id)
	if err != nil {
		log.Warn("remote session: no ICE configuration", "err", err)
		end("failed")
		_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "peer_failed"})
		return
	}
	if err := h.conn.Send(remoteipc.Message{Type: remoteipc.TypeICE, SessionID: id, ICE: &ice}); err != nil {
		_, _ = m.report(ctx, id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "helper_exited"})
		return
	}
	m.relay(ctx, g, h, inbox, end)
}

// awaitConsent waits for the helper's answer, never longer than the consent
// timeout plus a moment for the helper's own timer to report first.
func (m *Manager) awaitConsent(ctx context.Context, h *helper, inbox <-chan remoteipc.Message) string {
	timer := time.NewTimer(m.opt.ConsentTimeout + 5*time.Second)
	defer timer.Stop()
	for {
		select {
		case msg := <-inbox:
			if msg.Type == remoteipc.TypeConsent {
				return msg.Outcome
			}
		case <-h.closed:
			return remoteipc.ConsentUnavailable
		case <-timer.C:
			return remoteipc.ConsentTimedOut
		case <-ctx.Done():
			return remoteipc.ConsentTimedOut
		}
	}
}

// relay carries the technician's messages to the helper and the helper's to
// the control plane until either side ends the session.
func (m *Manager) relay(ctx context.Context, g protocol.RemoteGrant, h *helper, inbox <-chan remoteipc.Message, end func(string)) {
	id := g.SessionID
	log := m.opt.Log.With("session_id", id)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The technician's side: their offer, a goodbye, or the session ending.
	go func() {
		defer cancel()
		var after int64
		failures := 0
		for ctx.Err() == nil {
			batch, err := m.api().RemoteSignals(ctx, id, after)
			if err != nil {
				if errors.Is(err, client.ErrRemoteGone) || errors.Is(err, client.ErrUnauthorized) {
					end("ended")
					return
				}
				failures++
				if failures > 10 {
					log.Warn("remote session: lost the control plane", "err", err)
					end("ended")
					_, _ = m.report(context.WithoutCancel(ctx), id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "control_plane_lost"})
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(min(failures, 5)) * time.Second):
				}
				continue
			}
			failures = 0
			for _, sig := range batch.Signals {
				after = max(after, sig.Seq)
				sig := sig
				if err := h.conn.Send(remoteipc.Message{Type: remoteipc.TypeSignal, SessionID: id, Signal: &sig}); err != nil {
					return
				}
			}
			switch batch.State {
			case protocol.RemoteStateAccepted, protocol.RemoteStateActive:
			default:
				end("ended")
				return
			}
		}
	}()

	// The helper's side.
	for {
		select {
		case <-ctx.Done():
			if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				end("expired")
			}
			return
		case <-h.closed:
			_, _ = m.report(context.WithoutCancel(ctx), id, protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: "helper_exited"})
			return
		case msg := <-inbox:
			switch msg.Type {
			case remoteipc.TypeAnswer:
				if msg.Signal == nil {
					continue
				}
				if err := m.api().PostRemoteSignal(ctx, id, *msg.Signal); err != nil {
					log.Warn("remote session: could not send the answer", "err", err)
				}
			case remoteipc.TypeReport:
				if msg.Report == nil {
					continue
				}
				rep := *msg.Report
				rep.LocalUser = h.user
				if _, err := m.report(ctx, id, rep); err != nil {
					var conflict *client.RemoteConflictError
					if errors.As(err, &conflict) || errors.Is(err, client.ErrRemoteGone) {
						end("ended")
						return
					}
					log.Warn("remote session: report failed", "err", err)
				}
				if rep.State == protocol.RemoteStateEnded {
					return
				}
			}
		}
	}
}
