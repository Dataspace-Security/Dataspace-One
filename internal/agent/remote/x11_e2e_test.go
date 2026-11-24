//go:build linux

package remote_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image/jpeg"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/remotehelper"
	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/jezek/xgb/xtest"
	"github.com/pion/webrtc/v4"
)

// The whole device side on a real X server: a signed grant reaches the
// agent, the helper shows the real consent card, a click on Allow (made
// with XTEST, as a person's would be) says yes, the technician's browser
// (a pion peer) connects through the agent's relay and receives real JPEG
// frames of the X screen, asks for control, a click on the banner's "Allow
// control" grants it, and the browser's pointer move lands on the X server.
//
// Only against a headless, throwaway X server -- it clicks:
//
//	Xvfb :77 -screen 0 1280x800x24 -ac &
//	DSSONE_X11_TEST_DISPLAY=:77 go test -run X11 ./internal/agent/remote/
func TestX11EndToEnd(t *testing.T) {
	display := os.Getenv("DSSONE_X11_TEST_DISPLAY")
	if display == "" {
		t.Skip("set DSSONE_X11_TEST_DISPLAY to a throwaway X server")
	}
	t.Setenv("DISPLAY", display)
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("XDG_SESSION_TYPE", "x11")
	plat := remotehelper.Open()
	defer plat.Close()
	if plat.UI == nil || plat.Screen == nil || plat.Input == nil {
		t.Fatalf("platform: %s", plat.Why)
	}

	// The agent, its helper channel, and the helper.
	r := newRig(t, "", false)
	sock := filepath.Join(t.TempDir(), "x.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.mgr.Serve(ctx, ln)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go remotehelper.Serve(ctx, conn, remotehelper.Options{Log: slog.New(slog.DiscardHandler), Platform: plat,
		ConsentTimeout: 30 * time.Second})
	for i := 0; i < 200 && r.mgr.Helpers() < 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	x, err := xgb.NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := xtest.Init(x); err != nil {
		t.Fatal(err)
	}
	root := xproto.Setup(x).DefaultScreen(x).Root
	click := func(px, py int) {
		xtest.FakeInput(x, xproto.MotionNotify, 0, 0, root, int16(px), int16(py), 0)
		xtest.FakeInput(x, xproto.ButtonPress, 1, 0, root, 0, 0, 0)
		xtest.FakeInputChecked(x, xproto.ButtonRelease, 1, 0, root, 0, 0, 0).Check()
	}

	// The grant arrives and asks for control as well as view.
	r.offerCaps(t, "tok-x11", protocol.RemoteCapControl)
	r.api.waitFor(t, protocol.RemoteStatePrompted)
	card := findWindow(t, x, root, func(w, h int) bool { return h > 150 && w >= 400 })
	click(card.x+card.w-80, card.y+card.h-37)
	r.api.waitFor(t, protocol.RemoteStateAccepted)

	// The technician's browser.
	pc, _ := webrtc.NewPeerConnection(webrtc.Configuration{})
	defer pc.Close()
	ctl, _ := pc.CreateDataChannel(remotehelper.ChannelControl, nil)
	screen, _ := pc.CreateDataChannel(remotehelper.ChannelScreen, nil)
	opened := make(chan struct{})
	ctl.OnOpen(func() { close(opened) })
	msgs := make(chan remotehelper.CtlMessage, 16)
	ctl.OnMessage(func(m webrtc.DataChannelMessage) {
		var c remotehelper.CtlMessage
		if json.Unmarshal(m.Data, &c) == nil {
			msgs <- c
		}
	})
	frames := make(chan []byte, 2)
	var fmu sync.Mutex
	parts := map[uint32][][]byte{}
	screen.OnMessage(func(m webrtc.DataChannelMessage) {
		seq := binary.BigEndian.Uint32(m.Data[0:4])
		idx, count := int(binary.BigEndian.Uint16(m.Data[4:6])), int(binary.BigEndian.Uint16(m.Data[6:8]))
		fmu.Lock()
		defer fmu.Unlock()
		if parts[seq] == nil {
			parts[seq] = make([][]byte, count)
		}
		parts[seq][idx] = append([]byte(nil), m.Data[8:]...)
		for _, p := range parts[seq] {
			if p == nil {
				return
			}
		}
		select {
		case frames <- bytes.Join(parts[seq], nil):
		default:
		}
	})
	offer, _ := pc.CreateOffer(nil)
	gathered := webrtc.GatheringCompletePromise(pc)
	_ = pc.SetLocalDescription(offer)
	<-gathered
	r.api.offers <- protocol.RemoteSignal{Kind: protocol.RemoteSignalOffer, Body: pc.LocalDescription().SDP}
	answer := <-r.api.answers
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer.Body}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opened:
	case <-time.After(15 * time.Second):
		t.Fatal("no data channel")
	}
	send := func(m remotehelper.CtlMessage) {
		raw, _ := json.Marshal(m)
		_ = ctl.SendText(string(raw))
	}
	send(remotehelper.CtlMessage{T: "hello", Token: "tok-x11"})
	r.api.waitFor(t, protocol.RemoteStateActive)
	select {
	case f := <-frames:
		img, err := jpeg.Decode(bytes.NewReader(f))
		if err != nil || img.Bounds().Dx() < 100 {
			t.Fatalf("frame: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no frame of the X screen")
	}

	// Control: asked for, granted on the banner by a click.
	send(remotehelper.CtlMessage{T: "control_request"})
	time.Sleep(500 * time.Millisecond)
	bar := findWindow(t, x, root, func(w, h int) bool { return h == 40 })
	// "Allow control" is the leftmost of the three buttons on the right.
	clicked := false
	for _, dx := range []int{270} {
		click(bar.x+bar.w-dx, bar.y+20)
		select {
		case m := <-msgs:
			for m.T != "control" {
				m = <-msgs
			}
			if m.Granted == nil || !*m.Granted {
				t.Fatalf("control = %+v", m)
			}
			clicked = true
		case <-time.After(700 * time.Millisecond):
		}
		if clicked {
			break
		}
	}
	if !clicked {
		t.Fatal("Allow control on the banner was not seen")
	}
	send(remotehelper.CtlMessage{T: "mm", X: 0.25, Y: 0.5})
	w, h := plat.Screen.Size()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p, err := xproto.QueryPointer(x, root).Reply()
		if err == nil && int(p.RootX) == int(0.25*float64(w-1)+0.5) && int(p.RootY) == int(0.5*float64(h-1)+0.5) {
			for _, rep := range r.api.snapshot() {
				if rep.Granted == protocol.RemoteCapControl {
					return
				}
			}
			t.Fatal("the grant of control was not reported")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the technician's pointer move did not land")
}

type geom struct{ x, y, w, h int }

func findWindow(t *testing.T, x *xgb.Conn, root xproto.Window, match func(w, h int) bool) geom {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tree, err := xproto.QueryTree(x, root).Reply()
		if err == nil {
			for _, w := range tree.Children {
				a, err := xproto.GetWindowAttributes(x, w).Reply()
				if err != nil || !a.OverrideRedirect || a.MapState != xproto.MapStateViewable {
					continue
				}
				g, err := xproto.GetGeometry(x, xproto.Drawable(w)).Reply()
				if err == nil && match(int(g.Width), int(g.Height)) {
					return geom{int(g.X), int(g.Y), int(g.Width), int(g.Height)}
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("helper window not found")
	return geom{}
}
