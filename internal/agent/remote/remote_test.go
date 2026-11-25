package remote_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"image"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	agentremote "github.com/dataspace-security/dssone/internal/agent/remote"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/remotehelper"
	"github.com/dataspace-security/dssone/internal/remoteipc"
	"github.com/pion/webrtc/v4"
)

// The device end to end, minus the control plane and the screen: a signed
// grant arrives, the agent hands it to a helper in a desktop session, the
// person answers, and the technician's offer and the helper's answer cross
// through the agent. The control plane is a fake that records every report.

type fakeAPI struct {
	mu      sync.Mutex
	reports []protocol.RemoteStateReport
	offers  chan protocol.RemoteSignal
	answers chan protocol.RemoteSignal
	state   string
	seq     int64
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{offers: make(chan protocol.RemoteSignal, 4), answers: make(chan protocol.RemoteSignal, 4),
		state: protocol.RemoteStateRequested}
}

func (f *fakeAPI) RemoteState(_ context.Context, _ string, rep protocol.RemoteStateReport) (protocol.RemoteStateAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, rep)
	if rep.State != "" {
		f.state = rep.State
	}
	return protocol.RemoteStateAnswer{State: f.state}, nil
}

func (f *fakeAPI) RemoteSignals(ctx context.Context, _ string, after int64) (protocol.RemoteSignalBatch, error) {
	select {
	case s := <-f.offers:
		f.mu.Lock()
		f.seq++
		s.Seq = f.seq
		st := f.state
		f.mu.Unlock()
		return protocol.RemoteSignalBatch{Signals: []protocol.RemoteSignal{s}, State: st}, nil
	case <-time.After(100 * time.Millisecond):
	case <-ctx.Done():
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return protocol.RemoteSignalBatch{State: f.state}, nil
}

func (f *fakeAPI) PostRemoteSignal(_ context.Context, _ string, sig protocol.RemoteSignal) error {
	f.answers <- sig
	return nil
}

func (f *fakeAPI) RemoteICE(context.Context, string) (protocol.RemoteICEConfig, error) {
	return protocol.RemoteICEConfig{ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *fakeAPI) snapshot() []protocol.RemoteStateReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]protocol.RemoteStateReport(nil), f.reports...)
}

func (f *fakeAPI) states() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.reports {
		if r.State != "" {
			out = append(out, r.State)
		}
	}
	return out
}

func (f *fakeAPI) waitFor(t *testing.T, state string) protocol.RemoteStateReport {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		for _, r := range f.reports {
			if r.State == state {
				f.mu.Unlock()
				return r
			}
		}
		f.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("never reported %s; reported %v", state, f.states())
	return protocol.RemoteStateReport{}
}

// fakeUI answers the card as told and records the banner.
type fakeUI struct {
	answer string // "yes", "no", or "" for never
	mu     sync.Mutex
	banner *fakeBanner
	shown  chan *fakeBanner
}

func (u *fakeUI) Ask(ctx context.Context, card remotehelper.Card) (bool, error) {
	switch u.answer {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	<-ctx.Done()
	return false, remotehelper.ErrNoAnswer
}

func (u *fakeUI) ShowBanner(info remotehelper.BannerInfo, ev remotehelper.BannerEvents) (remotehelper.Banner, error) {
	b := &fakeBanner{ev: ev, info: info}
	u.mu.Lock()
	u.banner = b
	u.mu.Unlock()
	u.shown <- b
	return b, nil
}
func (u *fakeUI) Close() error { return nil }

type fakeBanner struct {
	mu     sync.Mutex
	info   remotehelper.BannerInfo
	ev     remotehelper.BannerEvents
	states []string
	closed bool
}

func (b *fakeBanner) SetState(s string) { b.mu.Lock(); b.states = append(b.states, s); b.mu.Unlock() }
func (b *fakeBanner) Close()            { b.mu.Lock(); b.closed = true; b.mu.Unlock() }

type stillScreen struct{}

func (stillScreen) Size() (int, int) { return 64, 48 }
func (stillScreen) Capture(dst *image.RGBA) (bool, error) {
	return true, nil
}
func (stillScreen) Close() error { return nil }

type rig struct {
	api    *fakeAPI
	mgr    *agentremote.Manager
	priv   ed25519.PrivateKey
	device string
	ui     *fakeUI
}

// fakeSessions is the OS's word on sessions, as a test says it: the active
// session, and the peer each successive helper connection is.
type fakeSessions struct {
	mu        sync.Mutex
	active    agentremote.Session
	activeErr error
	peers     []agentremote.Session
}

func (f *fakeSessions) Active() (agentremote.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active, f.activeErr
}

func (f *fakeSessions) PeerOf(net.Conn) (agentremote.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.peers) == 0 {
		return f.active, nil
	}
	p := f.peers[0]
	f.peers = f.peers[1:]
	return p, nil
}

// atTheScreen is a desktop whose every helper is in the active session.
func atTheScreen() *fakeSessions {
	return &fakeSessions{active: agentremote.Session{Key: "uid:1000", User: "asha"}}
}

func on(context.Context) bool { return true }

func newRig(t *testing.T, answer string, withHelper bool) *rig {
	t.Helper()
	return newRigWith(t, answer, withHelper, on)
}

func newRigWith(t *testing.T, answer string, withHelper bool, remoteOn func(context.Context) bool) *rig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	api := newFakeAPI()
	r := &rig{api: api, priv: priv, device: "dev-1", ui: &fakeUI{answer: answer, shown: make(chan *fakeBanner, 1)}}
	r.mgr = agentremote.New(agentremote.Options{
		DeviceID: r.device, Pinned: pub, API: func() agentremote.API { return api },
		Log: slog.New(slog.DiscardHandler), ConsentTimeout: 500 * time.Millisecond,
		Sessions: atTheScreen(), RemoteConnectOn: remoteOn,
	})
	sock := filepath.Join(t.TempDir(), "remote.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.mgr.Serve(ctx, ln)
	if withHelper {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		go remotehelper.Serve(ctx, conn, remotehelper.Options{
			Log: slog.New(slog.DiscardHandler), ConsentTimeout: 500 * time.Millisecond,
			Platform: remotehelper.Platform{Name: "test", UI: r.ui, Screen: stillScreen{}},
		})
		deadline := time.Now().Add(5 * time.Second)
		for r.mgr.Helpers() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if r.mgr.Helpers() != 1 {
			t.Fatal("the helper never connected")
		}
	}
	return r
}

func (r *rig) offer(t *testing.T, token string, unattended bool) {
	t.Helper()
	r.offerGrant(t, token, unattended)
}

func (r *rig) offerCaps(t *testing.T, token string, caps ...string) {
	t.Helper()
	r.offerGrant(t, token, false, caps...)
}

func (r *rig) offerGrant(t *testing.T, token string, unattended bool, caps ...string) {
	t.Helper()
	if err := r.mgr.Offer(context.Background(), r.grant(t, token, unattended, caps...)); err != nil {
		t.Fatalf("offer: %v", err)
	}
}

func (r *rig) grant(t *testing.T, token string, unattended bool, caps ...string) json.RawMessage {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	now := time.Now()
	g := protocol.RemoteGrant{
		SessionID: "sess-1", TenantID: "t", DeviceID: r.device,
		Technician: protocol.RemoteTechnician{Name: "Asha Rao", Organisation: "Bank", Initials: "AR"},
		Reason:     "Excel crashes on open", Capabilities: append([]string{protocol.RemoteCapView}, caps...),
		Unattended: unattended, TokenSHA256: sum[:], IssuedAt: now, PromptBy: now.Add(30 * time.Second),
		ExpiresAt: now.Add(time.Hour),
	}
	signed, err := protocol.SignRemoteGrant(g, func(b []byte) []byte { return ed25519.Sign(r.priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(signed)
	return payload
}

func TestAcceptedSessionConnectsAndTheBannerDisconnects(t *testing.T) {
	r := newRig(t, "yes", true)
	r.offer(t, "tok-123", false)
	r.api.waitFor(t, protocol.RemoteStatePrompted)
	r.api.waitFor(t, protocol.RemoteStateAccepted)

	var banner *fakeBanner
	select {
	case banner = <-r.ui.shown:
	case <-time.After(10 * time.Second):
		t.Fatal("no banner after consent")
	}
	if banner.info.Technician.Name != "Asha Rao" {
		t.Errorf("banner = %+v", banner.info)
	}

	// The technician's browser offers; the agent carries it to the helper and
	// the answer back.
	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctl, _ := pc.CreateDataChannel(remotehelper.ChannelControl, nil)
	if _, err := pc.CreateDataChannel(remotehelper.ChannelScreen, nil); err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{})
	ctl.OnOpen(func() { close(opened) })
	offer, _ := pc.CreateOffer(nil)
	gathered := webrtc.GatheringCompletePromise(pc)
	_ = pc.SetLocalDescription(offer)
	<-gathered
	r.api.offers <- protocol.RemoteSignal{Kind: protocol.RemoteSignalOffer, Body: pc.LocalDescription().SDP}
	var answer protocol.RemoteSignal
	select {
	case answer = <-r.api.answers:
	case <-time.After(20 * time.Second):
		t.Fatal("no answer came back through the agent")
	}
	if answer.Kind != protocol.RemoteSignalAnswer {
		t.Fatalf("answer kind %q", answer.Kind)
	}
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer.Body}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opened:
	case <-time.After(15 * time.Second):
		t.Fatal("data channel never opened")
	}
	raw, _ := json.Marshal(remotehelper.CtlMessage{T: "hello", Token: "tok-123"})
	_ = ctl.SendText(string(raw))
	r.api.waitFor(t, protocol.RemoteStateActive)

	// The person clicks Disconnect on the banner.
	banner.ev.Disconnect()
	rep := r.api.waitFor(t, protocol.RemoteStateEnded)
	if rep.Reason != "user_disconnected" {
		t.Errorf("ended for %q", rep.Reason)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		banner.mu.Lock()
		closed := banner.closed
		banner.mu.Unlock()
		if closed {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the banner stayed up after Disconnect")
}

func TestDeniedSessionIsReportedAndNothingIsShown(t *testing.T) {
	r := newRig(t, "no", true)
	r.offer(t, "tok", false)
	r.api.waitFor(t, protocol.RemoteStateDenied)
	select {
	case <-r.ui.shown:
		t.Error("a banner was shown after the person said no")
	case <-time.After(300 * time.Millisecond):
	}
}

// No answer is no.
func TestUnansweredCardTimesOut(t *testing.T) {
	r := newRig(t, "", true)
	r.offer(t, "tok", false)
	r.api.waitFor(t, protocol.RemoteStateTimedOut)
	for _, s := range r.api.states() {
		if s == protocol.RemoteStateAccepted {
			t.Error("accepted without an answer")
		}
	}
}

// No desktop session able to show the banner: refused, never silently run.
func TestNoHelperNoSession(t *testing.T) {
	r := newRig(t, "yes", false)
	r.offer(t, "tok", false)
	rep := r.api.waitFor(t, protocol.RemoteStateEnded)
	if rep.Reason != "no_desktop_session" {
		t.Errorf("ended for %q", rep.Reason)
	}
}

func TestAGrantForAnotherDeviceOrKeyIsRefused(t *testing.T) {
	r := newRig(t, "yes", true)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	sum := sha256.Sum256([]byte("x"))
	g := protocol.RemoteGrant{SessionID: "s", DeviceID: r.device, Reason: "a reason here",
		Capabilities: []string{"view"}, TokenSHA256: sum[:], PromptBy: now.Add(time.Minute), ExpiresAt: now.Add(time.Hour)}
	signed, _ := protocol.SignRemoteGrant(g, func(b []byte) []byte { return ed25519.Sign(otherKey, b) })
	payload, _ := json.Marshal(signed)
	if err := r.mgr.Offer(context.Background(), payload); err == nil {
		t.Error("a grant signed by another key was accepted")
	}
	g.DeviceID = "someone-else"
	signed, _ = protocol.SignRemoteGrant(g, func(b []byte) []byte { return ed25519.Sign(r.priv, b) })
	payload, _ = json.Marshal(signed)
	if err := r.mgr.Offer(context.Background(), payload); err == nil {
		t.Error("another device's grant was accepted")
	}
	time.Sleep(100 * time.Millisecond)
	if len(r.api.states()) != 0 {
		t.Errorf("a refused grant reported %v", r.api.states())
	}
}

// A helper the OS does not place in the active desktop session is refused:
// the helper channel hands a verified session grant and the WebRTC
// description to whoever reaches it, so a helper planted by another local
// account must not be the one asked. What the helper says about itself
// (local_user in the hello) is never believed: here the helper that claims
// to be the person at the screen is refused because the OS says otherwise,
// and the one that claims to be someone else is accepted because the OS
// says it is in the active session.
func TestAHelperFromAnotherLocalUserIsRefused(t *testing.T) {
	sessions := &fakeSessions{
		active: agentremote.Session{Key: "uid:1000", User: "asha"},
		peers: []agentremote.Session{
			{Key: "uid:1001", User: "eve"},
			{Key: "uid:1000", User: "asha"},
		},
	}
	mgr := agentremote.New(agentremote.Options{
		DeviceID: "dev-1", Pinned: ed25519.PublicKey{},
		API:      func() agentremote.API { return newFakeAPI() },
		Log:      slog.New(slog.DiscardHandler),
		Sessions: sessions, RemoteConnectOn: on,
	})
	sock := filepath.Join(t.TempDir(), "remote.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mgr.Serve(ctx, ln)

	hello := func(claim string) net.Conn {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		if err := remoteipc.NewConn(conn).Send(remoteipc.Message{Type: remoteipc.TypeHello, Hello: &remoteipc.Hello{
			Platform: "x11", UI: true, Capture: true, Input: true, LocalUser: claim}}); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	// Another account's helper, claiming to be asha, is refused.
	conn := hello("asha")
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the agent kept talking to a helper outside the active session")
	}
	if got := mgr.Helpers(); got != 0 {
		t.Fatalf("a helper from a different local user was accepted: %d connected", got)
	}

	// The helper the OS places in the active session is accepted, whatever
	// it claims.
	other := hello("eve")
	defer other.Close()
	deadline := time.Now().Add(3 * time.Second)
	for mgr.Helpers() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.Helpers(); got != 1 {
		t.Fatalf("the helper in the active session was refused: %d connected", got)
	}
}

// No source of sessions is no helper: default-deny.
func TestNoSessionSourceRefusesEveryHelper(t *testing.T) {
	for name, s := range map[string]agentremote.Sessions{
		"nil":                  nil,
		"source unavailable":   &fakeSessions{activeErr: agentremote.ErrSessionSourceUnavailable},
		"nobody at the screen": &fakeSessions{activeErr: agentremote.ErrNoActiveSession},
	} {
		t.Run(name, func(t *testing.T) {
			mgr := agentremote.New(agentremote.Options{
				DeviceID: "dev-1", API: func() agentremote.API { return newFakeAPI() },
				Log: slog.New(slog.DiscardHandler), Sessions: s, RemoteConnectOn: on,
			})
			sock := filepath.Join(t.TempDir(), "remote.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go mgr.Serve(ctx, ln)
			conn, err := net.Dial("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := remoteipc.NewConn(conn).Send(remoteipc.Message{Type: remoteipc.TypeHello, Hello: &remoteipc.Hello{
				Platform: "x11", UI: true, Capture: true, LocalUser: "asha"}}); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("the agent kept talking to the helper")
			}
			if mgr.Helpers() != 0 {
				t.Fatal("a helper was accepted with no word from the OS")
			}
		})
	}
}

// The device's own switch: while the signed ops document says remote connect
// is off, a grant that verifies is still refused -- nobody is asked, nothing
// is shown -- and the control plane is told why.
func TestTheAgentRefusesASessionWhileRemoteConnectIsOff(t *testing.T) {
	for name, remoteOn := range map[string]func(context.Context) bool{
		"switched off": func(context.Context) bool { return false },
		"not wired":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, "yes", true, remoteOn)
			err := r.mgr.Offer(context.Background(), r.grant(t, "tok", false))
			if !errors.Is(err, agentremote.ErrSwitchedOff) {
				t.Fatalf("offer while off = %v", err)
			}
			rep := r.api.waitFor(t, protocol.RemoteStateEnded)
			if rep.Reason != "remote_connect_disabled" {
				t.Errorf("ended for %q", rep.Reason)
			}
			for _, st := range r.api.states() {
				if st == protocol.RemoteStatePrompted || st == protocol.RemoteStateAccepted {
					t.Errorf("reported %s while remote connect was off", st)
				}
			}
			select {
			case <-r.ui.shown:
				t.Error("a banner was shown while remote connect was off")
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}
