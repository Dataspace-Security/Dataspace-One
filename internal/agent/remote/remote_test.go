package remote_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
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

func newRig(t *testing.T, answer string, withHelper bool) *rig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	api := newFakeAPI()
	r := &rig{api: api, priv: priv, device: "dev-1", ui: &fakeUI{answer: answer, shown: make(chan *fakeBanner, 1)}}
	r.mgr = agentremote.New(agentremote.Options{
		DeviceID: r.device, Pinned: pub, API: func() agentremote.API { return api },
		Log: slog.New(slog.DiscardHandler), ConsentTimeout: 500 * time.Millisecond,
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
	if err := r.mgr.Offer(context.Background(), payload); err != nil {
		t.Fatalf("offer: %v", err)
	}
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

// A helper that is not the user at the active desktop session is refused: the
// helper channel hands a verified session grant and the WebRTC description to
// whoever reaches it, so a helper planted by another local account must not be
// the one asked. Where the channel names its peer (a unix socket) the kernel's
// word is what is checked; here the peer is not identified, so the helper's own
// claim (LocalUser in the hello) is what the agent checks against the active
// session user.
func TestAHelperFromAnotherLocalUserIsRefused(t *testing.T) {
	// The active desktop session is "asha"; a helper that claims "eve" is
	// not her and is refused, a helper that claims "asha" is the one asked.
	mgr := agentremote.New(agentremote.Options{
		DeviceID: "dev-1", Pinned: ed25519.PublicKey{},
		API:      func() agentremote.API { return newFakeAPI() },
		Log:      slog.New(slog.DiscardHandler),
		ActiveSessionUser: func() (string, bool) { return "asha", true },
	})
	sock := filepath.Join(t.TempDir(), "remote.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mgr.Serve(ctx, ln)

	// A helper running as a different local account is refused.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := remoteipc.NewConn(conn)
	if err := c.Send(remoteipc.Message{Type: remoteipc.TypeHello, Hello: &remoteipc.Hello{
		Platform: "x11", UI: true, Capture: true, Input: true, LocalUser: "eve"}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for mgr.Helpers() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.Helpers(); got != 0 {
		t.Fatalf("a helper from a different local user was accepted: %d connected", got)
	}

	// A helper that is the active session user is accepted.
	other, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	oc := remoteipc.NewConn(other)
	if err := oc.Send(remoteipc.Message{Type: remoteipc.TypeHello, Hello: &remoteipc.Hello{
		Platform: "x11", UI: true, Capture: true, Input: true, LocalUser: "asha"}}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for mgr.Helpers() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.Helpers(); got != 1 {
		t.Fatalf("the helper that is the active session user was refused: %d connected", got)
	}
}
