package remotehelper

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/remoteipc"
)

// Options configure Run.
type Options struct {
	Version string
	Log     *slog.Logger
	// Platform is what this desktop can do; opened once by the caller.
	Platform Platform
	// LocalUser is the account this helper runs as, told to the agent in its
	// hello. Where the channel names the connecting account to the agent (the
	// kernel's SO_PEERCRED / LOCAL_PEERCRED on a unix socket) this is
	// ignored. On Windows, where the pipe does not identify the peer yet, the
	// agent checks it against the active desktop session user so a helper
	// planted by another local account is refused (internal/agent/remote).
	LocalUser string
	// Dial connects to the agent's helper channel.
	Dial func() (net.Conn, error)
	// ConsentTimeout overrides protocol.RemoteConsentTimeout. Tests only.
	ConsentTimeout time.Duration
	// ConnectWindow bounds the wait for the technician's offer after the
	// person says yes.
	ConnectWindow time.Duration
}

// Run connects to the agent and serves sessions until ctx ends, reconnecting
// when the agent restarts.
func Run(ctx context.Context, opt Options) error {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.ConsentTimeout <= 0 {
		opt.ConsentTimeout = protocol.RemoteConsentTimeout
	}
	if opt.ConnectWindow <= 0 {
		opt.ConnectWindow = 2 * time.Minute
	}
	wait := time.Second
	for ctx.Err() == nil {
		conn, err := opt.Dial()
		if err != nil {
			opt.Log.Debug("agent helper channel not reachable", "err", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
			wait = min(wait*2, 30*time.Second)
			continue
		}
		wait = time.Second
		if err := Serve(ctx, conn, opt); err != nil && ctx.Err() == nil {
			opt.Log.Info("agent helper channel closed", "err", err)
		}
	}
	return nil
}

// Hello is what this helper tells the agent it can do.
func (opt Options) Hello() remoteipc.Hello {
	p := opt.Platform
	return remoteipc.Hello{
		Version: opt.Version, Platform: p.Name, Display: p.Display,
		UI: p.UI != nil, Capture: p.Screen != nil, Input: p.Input != nil, Why: p.Why,
		LocalUser: opt.LocalUser,
	}
}

// Serve runs one connection to the agent.
func Serve(ctx context.Context, conn net.Conn, opt Options) error {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.ConsentTimeout <= 0 {
		opt.ConsentTimeout = protocol.RemoteConsentTimeout
	}
	if opt.ConnectWindow <= 0 {
		opt.ConnectWindow = 2 * time.Minute
	}
	c := remoteipc.NewConn(conn)
	defer c.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		c.Close()
	}()
	hello := opt.Hello()
	if err := c.Send(remoteipc.Message{Type: remoteipc.TypeHello, Hello: &hello}); err != nil {
		return err
	}

	var mu sync.Mutex
	var current *session
	for {
		msg, err := c.Receive()
		if err != nil {
			mu.Lock()
			if current != nil {
				current.end("agent_gone")
			}
			mu.Unlock()
			return err
		}
		mu.Lock()
		switch msg.Type {
		case remoteipc.TypeOffer:
			if msg.Grant == nil || msg.SessionID != msg.Grant.SessionID {
				mu.Unlock()
				continue
			}
			if current != nil || opt.Platform.UI == nil || opt.Platform.Screen == nil {
				_ = c.Send(remoteipc.Message{Type: remoteipc.TypeConsent, SessionID: msg.SessionID,
					Outcome: remoteipc.ConsentUnavailable})
				mu.Unlock()
				continue
			}
			s := newSession(ctx, c, opt, *msg.Grant)
			current = s
			go func() {
				s.run()
				mu.Lock()
				if current == s {
					current = nil
				}
				mu.Unlock()
			}()
		case remoteipc.TypeICE, remoteipc.TypeSignal, remoteipc.TypeEnd:
			if current != nil && current.grant.SessionID == msg.SessionID {
				current.deliver(msg)
			}
		}
		mu.Unlock()
	}
}

// session is one remote session on this desktop.
type session struct {
	ctx    context.Context
	cancel context.CancelFunc
	conn   *remoteipc.Conn
	opt    Options
	grant  protocol.RemoteGrant
	log    *slog.Logger
	inbox  chan remoteipc.Message
	// stopped closes when the agent ends the session.
	stopped  chan struct{}
	stopOnce sync.Once

	mu     sync.Mutex
	peer   *Peer
	banner Banner
	ended  sync.Once
}

func newSession(ctx context.Context, c *remoteipc.Conn, opt Options, g protocol.RemoteGrant) *session {
	ctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	return &session{ctx: ctx, cancel: cancel, conn: c, opt: opt, grant: g,
		log: opt.Log.With("session_id", g.SessionID), inbox: make(chan remoteipc.Message, 16),
		stopped: make(chan struct{})}
}

func (s *session) deliver(m remoteipc.Message) {
	if m.Type == remoteipc.TypeEnd {
		s.stopOnce.Do(func() { close(s.stopped) })
	}
	select {
	case s.inbox <- m:
	default:
	}
}

func (s *session) send(m remoteipc.Message) {
	m.SessionID = s.grant.SessionID
	_ = s.conn.Send(m)
}

func (s *session) report(rep protocol.RemoteStateReport) {
	s.send(remoteipc.Message{Type: remoteipc.TypeReport, Report: &rep})
}

// end tears the session down once, telling the agent why unless the agent
// is the one ending it.
func (s *session) end(reason string) {
	s.ended.Do(func() {
		s.mu.Lock()
		peer, banner := s.peer, s.banner
		s.mu.Unlock()
		if peer != nil {
			peer.Close(reason)
		}
		if banner != nil {
			banner.Close()
		}
		if reason != "agent_ended" && reason != "agent_gone" {
			s.report(protocol.RemoteStateReport{State: protocol.RemoteStateEnded, Reason: reason})
		}
		s.cancel()
	})
}

func (s *session) run() {
	defer s.end("ended")
	g := s.grant
	ui := s.opt.Platform.UI

	if !g.Unattended {
		cardCtx, cancelCard := context.WithTimeout(s.ctx, s.opt.ConsentTimeout)
		// The technician cancelling, or the agent ending, takes the card down.
		go func() {
			select {
			case <-cardCtx.Done():
			case <-s.stopped:
				cancelCard()
				s.cancel()
			}
		}()
		ok, err := ui.Ask(cardCtx, Card{
			Technician: g.Technician, Reason: g.Reason, Ticket: g.Ticket,
			AsksControl: g.Has(protocol.RemoteCapControl), Recorded: g.Recorded,
			RecordingRetention: g.RecordingRetention, Timeout: int(s.opt.ConsentTimeout / time.Second),
		})
		cancelCard()
		outcome := remoteipc.ConsentDenied
		switch {
		case err == nil && ok:
			outcome = remoteipc.ConsentAccepted
		case errors.Is(err, ErrNoAnswer), errors.Is(err, context.DeadlineExceeded):
			outcome = remoteipc.ConsentTimedOut
		case err != nil && s.ctx.Err() != nil:
			// Ended from the other side while the card was up.
			s.ended.Do(func() {})
			return
		case err != nil:
			s.log.Warn("could not show the consent card", "err", err)
			outcome = remoteipc.ConsentUnavailable
		}
		s.send(remoteipc.Message{Type: remoteipc.TypeConsent, Outcome: outcome})
		if outcome != remoteipc.ConsentAccepted {
			s.ended.Do(func() {})
			return
		}
	}

	banner, err := ui.ShowBanner(BannerInfo{
		Technician: g.Technician, Reason: firstOf(g.Reason, g.Ticket),
		Unattended: g.Unattended, Recorded: g.Recorded,
	}, BannerEvents{
		Disconnect:   func() { go s.end("user_disconnected") },
		AllowControl: func() { go s.setControl(true) },
		DenyControl:  func() { go s.denyControl() },
		StopControl:  func() { go s.setControl(false) },
	})
	if err != nil {
		// No banner, no session.
		s.log.Warn("could not show the session banner; ending", "err", err)
		s.end("no_banner")
		return
	}
	banner.SetState(BannerWaitingConnect)
	s.mu.Lock()
	s.banner = banner
	s.mu.Unlock()

	var ice *protocol.RemoteICEConfig
	connectBy := time.NewTimer(s.opt.ConnectWindow)
	defer connectBy.Stop()
	for {
		select {
		case <-s.ctx.Done():
			s.end("expired")
			return
		case <-connectBy.C:
			s.mu.Lock()
			connected := s.peer != nil
			s.mu.Unlock()
			if !connected {
				s.end("peer_failed")
				return
			}
		case m := <-s.inbox:
			switch m.Type {
			case remoteipc.TypeEnd:
				s.end("agent_ended")
				return
			case remoteipc.TypeICE:
				ice = m.ICE
			case remoteipc.TypeSignal:
				if m.Signal == nil {
					continue
				}
				switch m.Signal.Kind {
				case protocol.RemoteSignalBye:
					s.end("technician_left")
					return
				case protocol.RemoteSignalOffer:
					if err := s.answer(ice, m.Signal.Body); err != nil {
						s.log.Warn("could not answer the technician's offer", "err", err)
						s.end("peer_failed")
						return
					}
				}
			}
		}
	}
}

func (s *session) answer(ice *protocol.RemoteICEConfig, offer string) error {
	s.mu.Lock()
	if s.peer != nil {
		s.mu.Unlock()
		return errors.New("a second offer for a session already connecting")
	}
	s.mu.Unlock()
	cfg := PeerConfig{
		TokenSHA256: s.grant.TokenSHA256, Screen: s.opt.Platform.Screen, Input: s.opt.Platform.Input, Log: s.log,
		Events: PeerEvents{
			Authenticated: func() {
				s.report(protocol.RemoteStateReport{State: protocol.RemoteStateActive})
				s.bannerState(BannerViewing)
			},
			ControlRequested: func() {
				if !s.grant.Has(protocol.RemoteCapControl) || s.opt.Platform.Input == nil {
					s.mu.Lock()
					p := s.peer
					s.mu.Unlock()
					if p != nil {
						p.SetControl(false)
					}
					return
				}
				s.bannerState(BannerControlAsked)
			},
			Used: func(c string) {
				s.report(protocol.RemoteStateReport{Used: []string{c}})
			},
			Closed: func(reason string) { go s.end(reason) },
		},
	}
	if ice != nil {
		cfg.ICE = *ice
	}
	p, err := NewPeer(cfg)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.peer = p
	s.mu.Unlock()
	sdp, err := p.Answer(s.ctx, offer)
	if err != nil {
		return err
	}
	s.send(remoteipc.Message{Type: remoteipc.TypeAnswer, Signal: &protocol.RemoteSignal{
		Kind: protocol.RemoteSignalAnswer, Body: sdp,
	}})
	return nil
}

func (s *session) bannerState(state string) {
	s.mu.Lock()
	b := s.banner
	s.mu.Unlock()
	if b != nil {
		b.SetState(state)
	}
}

// setControl is the person's click: allow, or take control back.
func (s *session) setControl(on bool) {
	s.mu.Lock()
	p := s.peer
	s.mu.Unlock()
	if p == nil || !s.grant.Has(protocol.RemoteCapControl) {
		return
	}
	p.SetControl(on)
	if on {
		s.bannerState(BannerControlling)
		s.report(protocol.RemoteStateReport{Granted: protocol.RemoteCapControl})
	} else {
		s.bannerState(BannerViewing)
		s.report(protocol.RemoteStateReport{Revoked: protocol.RemoteCapControl})
	}
}

func (s *session) denyControl() {
	s.mu.Lock()
	p := s.peer
	s.mu.Unlock()
	if p != nil {
		p.SetControl(false)
	}
	s.bannerState(BannerViewing)
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
