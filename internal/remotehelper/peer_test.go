package remotehelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"image"
	"image/jpeg"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/pion/webrtc/v4"
)

// fakeScreen is a 320x200 desktop with a gradient on it.
type fakeScreen struct{ calls int }

func (s *fakeScreen) Size() (int, int) { return 320, 200 }
func (s *fakeScreen) Capture(dst *image.RGBA) (bool, error) {
	s.calls++
	for y := 0; y < dst.Rect.Dy(); y++ {
		for x := 0; x < dst.Rect.Dx(); x++ {
			o := dst.PixOffset(x, y)
			dst.Pix[o], dst.Pix[o+1], dst.Pix[o+2], dst.Pix[o+3] = byte(x), byte(y), 0x80, 0xff
		}
	}
	return s.calls == 1, nil
}
func (s *fakeScreen) Close() error { return nil }

type inputEvent struct {
	kind string
	a, b int
	down bool
}

type fakeInput struct {
	mu     sync.Mutex
	events []inputEvent
}

func (in *fakeInput) add(e inputEvent) {
	in.mu.Lock()
	in.events = append(in.events, e)
	in.mu.Unlock()
}
func (in *fakeInput) Move(x, y int) error { in.add(inputEvent{kind: "move", a: x, b: y}); return nil }
func (in *fakeInput) Button(b int, down bool) error {
	in.add(inputEvent{kind: "button", a: b, down: down})
	return nil
}
func (in *fakeInput) Scroll(n int) error { in.add(inputEvent{kind: "scroll", a: n}); return nil }
func (in *fakeInput) Key(ks uint32, down bool) error {
	in.add(inputEvent{kind: "key", a: int(ks), down: down})
	return nil
}
func (in *fakeInput) Close() error { return nil }
func (in *fakeInput) snapshot() []inputEvent {
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([]inputEvent(nil), in.events...)
}

// browser is a pion peer standing in for the technician's RTCPeerConnection:
// it offers the two data channels the viewer creates.
type browser struct {
	pc     *webrtc.PeerConnection
	ctl    *webrtc.DataChannel
	screen *webrtc.DataChannel
	ctlIn  chan CtlMessage
	frames chan []byte
	opened chan struct{}
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	b := &browser{pc: pc, ctlIn: make(chan CtlMessage, 32), frames: make(chan []byte, 8), opened: make(chan struct{})}
	if b.ctl, err = pc.CreateDataChannel(ChannelControl, nil); err != nil {
		t.Fatal(err)
	}
	if b.screen, err = pc.CreateDataChannel(ChannelScreen, nil); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	b.ctl.OnOpen(func() { once.Do(func() { close(b.opened) }) })
	b.ctl.OnMessage(func(m webrtc.DataChannelMessage) {
		var msg CtlMessage
		if json.Unmarshal(m.Data, &msg) == nil {
			b.ctlIn <- msg
		}
	})
	// Reassemble frames the way the viewer does.
	var mu sync.Mutex
	parts := map[uint32][][]byte{}
	b.screen.OnMessage(func(m webrtc.DataChannelMessage) {
		if len(m.Data) < FrameHeader {
			return
		}
		seq := binary.BigEndian.Uint32(m.Data[0:4])
		idx := int(binary.BigEndian.Uint16(m.Data[4:6]))
		count := int(binary.BigEndian.Uint16(m.Data[6:8]))
		mu.Lock()
		defer mu.Unlock()
		if parts[seq] == nil {
			parts[seq] = make([][]byte, count)
		}
		parts[seq][idx] = append([]byte(nil), m.Data[FrameHeader:]...)
		for _, p := range parts[seq] {
			if p == nil {
				return
			}
		}
		b.frames <- bytes.Join(parts[seq], nil)
		delete(parts, seq)
	})
	return b
}

func (b *browser) offer(t *testing.T) string {
	t.Helper()
	offer, err := b.pc.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	gathered := webrtc.GatheringCompletePromise(b.pc)
	if err := b.pc.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	<-gathered
	return b.pc.LocalDescription().SDP
}

func (b *browser) send(t *testing.T, m CtlMessage) {
	t.Helper()
	raw, _ := json.Marshal(m)
	if err := b.ctl.SendText(string(raw)); err != nil {
		t.Fatal(err)
	}
}

func (b *browser) expect(t *testing.T, kind string) CtlMessage {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case m := <-b.ctlIn:
			if m.T == kind {
				return m
			}
		case <-deadline:
			t.Fatalf("no %q message", kind)
		}
	}
}

func connect(t *testing.T, token string, ev PeerEvents, in Input) (*browser, *Peer) {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	p, err := NewPeer(PeerConfig{TokenSHA256: sum[:], Screen: &fakeScreen{}, Input: in, Events: ev, FPS: 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close("test_done") })
	b := newBrowser(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	answer, err := p.Answer(ctx, b.offer(t))
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	if err := b.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-b.opened:
	case <-time.After(15 * time.Second):
		t.Fatal("the data channel never opened")
	}
	return b, p
}

// A loopback: the browser's offer and data channels connect to the helper's
// peer; frames flow only after the right token; input lands only after the
// person grants control, and each first use is reported.
func TestPeerLoopbackFramesAndControl(t *testing.T) {
	var mu sync.Mutex
	used := map[string]bool{}
	authed := make(chan struct{})
	asked := make(chan struct{}, 1)
	in := &fakeInput{}
	b, p := connect(t, "grant-token-1", PeerEvents{
		Authenticated:    func() { close(authed) },
		ControlRequested: func() { asked <- struct{}{} },
		Used:             func(c string) { mu.Lock(); used[c] = true; mu.Unlock() },
	}, in)

	// Input before the token is ignored, and so is everything else.
	b.send(t, CtlMessage{T: "mm", X: 0.5, Y: 0.5})
	b.send(t, CtlMessage{T: "hello", Token: "grant-token-1"})
	select {
	case <-authed:
	case <-time.After(10 * time.Second):
		t.Fatal("the token was not accepted")
	}
	if m := b.expect(t, "screen"); m.SW != 320 || m.SH != 200 {
		t.Errorf("screen = %+v", m)
	}
	select {
	case frame := <-b.frames:
		img, err := jpeg.Decode(bytes.NewReader(frame))
		if err != nil {
			t.Fatalf("frame does not decode: %v", err)
		}
		if img.Bounds().Dx() != 320 || img.Bounds().Dy() != 200 {
			t.Errorf("frame is %v", img.Bounds())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no frame arrived")
	}

	// View only: input is dropped until control is granted.
	b.send(t, CtlMessage{T: "md", X: 0.5, Y: 0.5, B: 0})
	b.send(t, CtlMessage{T: "control_request"})
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the control request was not passed on")
	}
	if got := in.snapshot(); len(got) != 0 {
		t.Fatalf("input landed without control: %+v", got)
	}
	p.SetControl(true)
	if m := b.expect(t, "control"); m.Granted == nil || !*m.Granted {
		t.Fatalf("control = %+v", m)
	}
	b.send(t, CtlMessage{T: "mm", X: 1, Y: 0})
	b.send(t, CtlMessage{T: "md", X: 0, Y: 1, B: 2})
	b.send(t, CtlMessage{T: "kd", Code: "KeyA"})
	deadline := time.Now().Add(10 * time.Second)
	for len(in.snapshot()) < 4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := in.snapshot()
	want := []inputEvent{{kind: "move", a: 319, b: 0}, {kind: "move", a: 0, b: 199}, {kind: "button", a: 3, down: true},
		{kind: "key", a: 'a', down: true}}
	if len(got) != len(want) {
		t.Fatalf("input = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("input[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	// Taking control back stops input again.
	p.SetControl(false)
	b.expect(t, "control")
	b.send(t, CtlMessage{T: "mm", X: 0.2, Y: 0.2})
	time.Sleep(200 * time.Millisecond)
	if n := len(in.snapshot()); n != 4 {
		t.Errorf("input after control was taken back: %d events", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if !used[protocol.RemoteCapView] || !used[protocol.RemoteCapControl] {
		t.Errorf("used = %v", used)
	}
}

// The wrong token closes the connection without a single frame.
func TestPeerRefusesTheWrongToken(t *testing.T) {
	closed := make(chan string, 1)
	b, _ := connect(t, "right-token", PeerEvents{
		Authenticated: func() { t.Error("authenticated with the wrong token") },
		Closed:        func(reason string) { closed <- reason },
	}, &fakeInput{})
	b.send(t, CtlMessage{T: "hello", Token: "wrong-token"})
	if m := b.expect(t, "error"); m.Reason != "bad_token" {
		t.Errorf("error = %+v", m)
	}
	select {
	case r := <-closed:
		if r != "bad_token" {
			t.Errorf("closed for %q", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the peer stayed open")
	}
	select {
	case <-b.frames:
		t.Error("a frame was sent to a peer without the token")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestKeysymFor(t *testing.T) {
	for _, c := range []struct {
		code, key string
		want      uint32
	}{
		{"KeyQ", "q", 'q'}, {"KeyQ", "Q", 'q'}, {"Digit7", "&", '7'}, {"Enter", "Enter", 0xff0d},
		{"ShiftLeft", "Shift", 0xffe1}, {"F12", "F12", 0xffc9}, {"", "€", 0x01000000 + 0x20ac},
		{"Unknown", "Unidentified", 0},
	} {
		if got := KeysymFor(c.code, c.key); got != c.want {
			t.Errorf("KeysymFor(%q, %q) = %#x, want %#x", c.code, c.key, got, c.want)
		}
	}
}
