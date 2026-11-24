//go:build linux

package remotehelper

import (
	"context"
	"image"
	"os"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// The real X11 pieces against a real X server: capture, XTEST input, and the
// consent card answered by a synthetic click on Allow. Only with
// DSSONE_X11_TEST_DISPLAY naming a headless, throwaway server (Xvfb) -- this
// test moves the pointer and clicks, so it must never run against a person's
// own desktop, and a nested server (Xephyr) would put a window on one.
//
//	Xvfb :77 -screen 0 1280x800x24 -ac &
//	DSSONE_X11_TEST_DISPLAY=:77 go test -run X11 ./internal/remotehelper/
func x11Display(t *testing.T) {
	t.Helper()
	d := os.Getenv("DSSONE_X11_TEST_DISPLAY")
	if d == "" {
		t.Skip("set DSSONE_X11_TEST_DISPLAY to a throwaway X server")
	}
	t.Setenv("DISPLAY", d)
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("XDG_SESSION_TYPE", "x11")
}

func TestX11CaptureInputAndConsentCard(t *testing.T) {
	x11Display(t)
	p := Open()
	defer p.Close()
	if p.Screen == nil || p.Input == nil || p.UI == nil {
		t.Fatalf("platform = %+v", p)
	}
	w, h := p.Screen.Size()
	if w < 100 || h < 100 {
		t.Fatalf("screen %dx%d", w, h)
	}

	// Capture, scaled.
	dst := image.NewRGBA(image.Rect(0, 0, w/2, h/2))
	changed, err := p.Screen.Capture(dst)
	if err != nil || !changed {
		t.Fatalf("capture = %v %v", changed, err)
	}
	if again, _ := p.Screen.Capture(dst); again {
		t.Error("an unchanged screen was reported changed")
	}

	// Input lands where it says.
	if err := p.Input.Move(123, 77); err != nil {
		t.Fatal(err)
	}
	conn, err := xgb.NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	root := xproto.Setup(conn).DefaultScreen(conn).Root
	ptr, err := xproto.QueryPointer(conn, root).Reply()
	if err != nil || ptr.RootX != 123 || ptr.RootY != 77 {
		t.Fatalf("pointer at %d,%d (%v)", ptr.RootX, ptr.RootY, err)
	}
	if err := p.Input.Key(KeysymFor("KeyA", "a"), true); err != nil {
		t.Errorf("key: %v", err)
	}
	_ = p.Input.Key(KeysymFor("KeyA", "a"), false)

	// The card, answered by a click on Allow (bottom right of the card).
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	answer := make(chan bool, 1)
	go func() {
		ok, err := p.UI.Ask(ctx, Card{
			Technician: protocol.RemoteTechnician{Name: "Asha Rao", Organisation: "Alpha Bank",
				Email: "asha@alpha.example", Initials: "AR"},
			Reason: "Outlook will not open since the update", Ticket: "INC-2041", AsksControl: true, Timeout: 60,
		})
		if err != nil {
			t.Errorf("ask: %v", err)
		}
		answer <- ok
	}()
	card := waitForWindow(t, conn, root, 520)
	g, err := xproto.GetGeometry(conn, xproto.Drawable(card)).Reply()
	if err != nil {
		t.Fatal(err)
	}
	x, y := int(g.X)+int(g.Width)-20-60, int(g.Y)+int(g.Height)-20-17
	_ = p.Input.Move(x, y)
	_ = p.Input.Button(1, true)
	_ = p.Input.Button(1, false)
	select {
	case ok := <-answer:
		if !ok {
			t.Error("Allow was read as no")
		}
	case <-ctx.Done():
		t.Fatal("the click on Allow was not seen")
	}

	// No answer is no.
	short, cancelShort := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancelShort()
	if ok, err := p.UI.Ask(short, Card{Technician: protocol.RemoteTechnician{Name: "X"}, Reason: "reason here", Timeout: 1}); ok || err != ErrNoAnswer {
		t.Errorf("unanswered = %v %v", ok, err)
	}

	// The banner and frame go up, and Disconnect is a real click.
	gone := make(chan struct{}, 1)
	b, err := p.UI.ShowBanner(BannerInfo{Technician: protocol.RemoteTechnician{Name: "Asha Rao", Organisation: "Alpha Bank"}},
		BannerEvents{Disconnect: func() { gone <- struct{}{} }})
	if err != nil {
		t.Fatal(err)
	}
	b.SetState(BannerViewing)
	bar := waitForWindow(t, conn, root, 40)
	bg, _ := xproto.GetGeometry(conn, xproto.Drawable(bar)).Reply()
	_ = p.Input.Move(int(bg.X)+int(bg.Width)-20, int(bg.Y)+20)
	_ = p.Input.Button(1, true)
	_ = p.Input.Button(1, false)
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("Disconnect on the banner was not seen")
	}
	b.Close()
}

// waitForWindow finds a mapped override-redirect window of the given height
// named by the helper.
func waitForWindow(t *testing.T, conn *xgb.Conn, root xproto.Window, height int) xproto.Window {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tree, err := xproto.QueryTree(conn, root).Reply()
		if err == nil {
			for _, w := range tree.Children {
				attr, err := xproto.GetWindowAttributes(conn, w).Reply()
				if err != nil || !attr.OverrideRedirect || attr.MapState != xproto.MapStateViewable {
					continue
				}
				g, err := xproto.GetGeometry(conn, xproto.Drawable(w)).Reply()
				if err == nil && (int(g.Height) == height || (height > 100 && int(g.Height) > 150 && int(g.Width) >= 400)) {
					return w
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no helper window of height %d", height)
	return 0
}
