package sessionhelper

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// richClip is a clipboard with a moving foreground, images and a remote
// session flag.
type richClip struct {
	fakeClip
	fmu    sync.Mutex
	fg     string
	image  bool
	remote bool
}

func (r *richClip) Foreground() string { r.fmu.Lock(); defer r.fmu.Unlock(); return r.fg }
func (r *richClip) focus(exe string)   { r.fmu.Lock(); r.fg = exe; r.fmu.Unlock() }
func (r *richClip) HasImage() bool     { r.fmu.Lock(); defer r.fmu.Unlock(); return r.image }
func (r *richClip) Remote() bool       { return r.remote }
func (r *richClip) copyImage() {
	r.fmu.Lock()
	r.image = true
	r.fmu.Unlock()
	r.mu.Lock()
	r.seq++
	r.text = ""
	r.mu.Unlock()
}

type fakeOverlay struct {
	mu    sync.Mutex
	shown []string
}

func (f *fakeOverlay) Show(t string) { f.mu.Lock(); f.shown = append(f.shown, t); f.mu.Unlock() }
func (f *fakeOverlay) Hide()         { f.mu.Lock(); f.shown = append(f.shown, ""); f.mu.Unlock() }
func (f *fakeOverlay) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.shown) == 0 {
		return "<none>"
	}
	return f.shown[len(f.shown)-1]
}

// An image on the clipboard is reported as one; text copied here is offered
// again, once, when focus moves to a Remote Desktop client; the session's
// remote flag rides on every copy; a watermark from the agent is shown and
// taken down when the agent goes.
func TestTheHelperReportsImagesRemotePastesAndShowsTheWatermark(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan sessionipc.Message, 16)
	var agentConn net.Conn
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		agentConn = c
		close(accepted)
		conn := sessionipc.NewConn(c)
		_ = conn.Write(sessionipc.Message{Type: sessionipc.TypeWatermark, Watermark: "priya · LAPTOP-7"})
		for {
			m, err := conn.Read()
			if err != nil {
				return
			}
			got <- m
		}
	}()
	clip := &richClip{remote: true}
	clip.focus("WINWORD.EXE")
	ov := &fakeOverlay{}
	h := &Helper{Clip: clip, Overlay: ov, Poll: 5 * time.Millisecond, Retry: time.Hour,
		Dial: func() (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	<-accepted
	next := func() sessionipc.Message {
		t.Helper()
		select {
		case m := <-got:
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("nothing sent")
			return sessionipc.Message{}
		}
	}
	waitUntil(t, func() bool { return ov.last() == "priya · LAPTOP-7" })

	time.Sleep(30 * time.Millisecond)
	clip.copyImage()
	if m := next(); !m.Image || m.Text != "" || !m.Remote {
		t.Fatalf("image: %+v", m)
	}
	clip.copy("account 1234")
	if m := next(); m.Text != "account 1234" || m.Target != "" || m.Foreground != "WINWORD.EXE" {
		t.Fatalf("copy: %+v", m)
	}
	clip.focus(`C:\Windows\System32\mstsc.exe`)
	m := next()
	if m.Target != `C:\Windows\System32\mstsc.exe` || m.Text != "account 1234" || m.Foreground != "WINWORD.EXE" {
		t.Fatalf("offer to the remote session: %+v", m)
	}
	// Back and forth again: offered once only.
	clip.focus("WINWORD.EXE")
	time.Sleep(30 * time.Millisecond)
	clip.focus(`C:\Windows\System32\mstsc.exe`)
	select {
	case m := <-got:
		t.Fatalf("offered twice: %+v", m)
	case <-time.After(100 * time.Millisecond):
	}

	agentConn.Close()
	waitUntil(t, func() bool { return ov.last() == "" })
}

func TestOverlayTextAndTiles(t *testing.T) {
	at := time.Date(2026, 12, 10, 9, 5, 0, 0, time.UTC)
	if got := OverlayText("priya · LAPTOP-7", at); got != "priya · LAPTOP-7 · 2026-12-10 09:05" {
		t.Fatal(got)
	}
	if got := asciiLine("priya · é"); got != "priya - ?" {
		t.Fatal(got)
	}
	ts := tiles(1920, 1080, 300)
	if len(ts) < 6 {
		t.Fatalf("too few tiles: %d", len(ts))
	}
	for _, p := range ts {
		if p[1] >= 1080 {
			t.Fatalf("tile off screen: %v", p)
		}
	}
	if !IsRDPClient("mstsc.exe") || !IsRDPClient("/usr/bin/xfreerdp") || IsRDPClient("WINWORD.EXE") || IsRDPClient("") {
		t.Fatal("RDP clients")
	}
	if !imageTypes([]byte("TARGETS\nimage/png\n")) || !imageTypes([]byte("«class PNGf», 1234")) || imageTypes([]byte("UTF8_STRING\nTEXT")) {
		t.Fatal("image types")
	}
}
