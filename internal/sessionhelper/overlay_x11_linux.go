//go:build linux

package sessionhelper

import (
	"os"
	"sync"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/shape"
	"github.com/jezek/xgb/xproto"
)

// x11Overlay is the screen watermark on an X display: a window covering the
// screen whose shape is the text itself (a 1-bit mask the text is drawn
// into), so only the letters show and nothing needs a compositor; its input
// shape is empty, so every click goes to the window underneath. It is
// override-redirect (no window-manager frame) and re-raised every 30 s,
// when the time on it is redrawn.
type x11Overlay struct {
	mu   sync.Mutex
	text string
	on   bool
	wake chan struct{}
	once sync.Once
}

// newOverlay is the Linux overlay, or nil without an X display.
func newOverlay() Overlay {
	if os.Getenv("DISPLAY") == "" {
		return nil
	}
	return &x11Overlay{wake: make(chan struct{}, 1)}
}

func (o *x11Overlay) Show(text string) {
	o.mu.Lock()
	o.text, o.on = text, true
	o.mu.Unlock()
	o.once.Do(func() { go o.loop() })
	o.poke()
}

func (o *x11Overlay) Hide() {
	o.mu.Lock()
	o.on = false
	o.mu.Unlock()
	o.poke()
}

func (o *x11Overlay) poke() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// loop owns the X connection. It reconnects after a failure (the X server
// restarted) every 30 s while the watermark is on.
func (o *x11Overlay) loop() {
	for {
		if err := o.serve(); err != nil {
			time.Sleep(30 * time.Second)
		}
	}
}

func (o *x11Overlay) serve() error {
	c, err := xgb.NewConn()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := shape.Init(c); err != nil {
		return err
	}
	scr := xproto.Setup(c).DefaultScreen(c)
	w, h := scr.WidthInPixels, scr.HeightInPixels
	win, err := xproto.NewWindowId(c)
	if err != nil {
		return err
	}
	// A mid grey reads on light and dark screens alike.
	if err := xproto.CreateWindowChecked(c, xproto.WindowClassCopyFromParent, win, scr.Root, 0, 0, w, h, 0,
		xproto.WindowClassInputOutput, scr.RootVisual,
		xproto.CwBackPixel|xproto.CwOverrideRedirect, []uint32{0x8a8a8a, 1}).Check(); err != nil {
		return err
	}
	// Clicks pass through: an empty input region.
	shape.Rectangles(c, shape.SoSet, shape.SkInput, xproto.ClipOrderingUnsorted, win, 0, 0, nil)
	font, err := xproto.NewFontId(c)
	if err != nil {
		return err
	}
	if xproto.OpenFontChecked(c, font, uint16(len("10x20")), "10x20").Check() != nil {
		if err := xproto.OpenFontChecked(c, font, uint16(len("fixed")), "fixed").Check(); err != nil {
			return err
		}
	}
	mapped := false
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		o.mu.Lock()
		text, on := o.text, o.on
		o.mu.Unlock()
		switch {
		case on:
			if err := o.mask(c, win, font, w, h, asciiLine(OverlayText(text, time.Now()))); err != nil {
				return err
			}
			if !mapped {
				xproto.MapWindow(c, win)
				mapped = true
			}
			xproto.ConfigureWindow(c, win, xproto.ConfigWindowStackMode, []uint32{xproto.StackModeAbove})
		case mapped:
			xproto.UnmapWindow(c, win)
			mapped = false
		}
		if _, err := xproto.GetInputFocus(c).Reply(); err != nil {
			return err // the connection is gone
		}
		select {
		case <-o.wake:
		case <-tick.C:
		}
	}
}

// mask redraws the window's shape: the line, tiled across the screen.
func (o *x11Overlay) mask(c *xgb.Conn, win xproto.Window, font xproto.Font, w, h uint16, line string) error {
	pm, err := xproto.NewPixmapId(c)
	if err != nil {
		return err
	}
	if err := xproto.CreatePixmapChecked(c, 1, pm, xproto.Drawable(win), w, h).Check(); err != nil {
		return err
	}
	defer xproto.FreePixmap(c, pm)
	gc, err := xproto.NewGcontextId(c)
	if err != nil {
		return err
	}
	xproto.CreateGC(c, gc, xproto.Drawable(pm), xproto.GcForeground|xproto.GcBackground|xproto.GcFont, []uint32{0, 0, uint32(font)})
	defer xproto.FreeGC(c, gc)
	xproto.PolyFillRectangle(c, xproto.Drawable(pm), gc, []xproto.Rectangle{{Width: w, Height: h}})
	xproto.ChangeGC(c, gc, xproto.GcForeground, []uint32{1})
	if len(line) > 250 {
		line = line[:250]
	}
	for _, p := range tiles(int(w), int(h), len(line)*10) {
		xproto.ImageText8(c, byte(len(line)), xproto.Drawable(pm), gc, int16(p[0]), int16(p[1]), line)
	}
	return shape.MaskChecked(c, shape.SoSet, shape.SkBounding, win, 0, 0, pm).Check()
}
