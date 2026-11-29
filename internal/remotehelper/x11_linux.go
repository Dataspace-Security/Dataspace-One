//go:build linux

package remotehelper

import (
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/jezek/xgb/xtest"
)

// Open finds out what this desktop can do. An X11 session gets capture,
// input and the UI; a Wayland session gets nothing, and says why.
func Open() Platform {
	display := os.Getenv("DISPLAY")
	if os.Getenv("WAYLAND_DISPLAY") != "" || strings.EqualFold(os.Getenv("XDG_SESSION_TYPE"), "wayland") {
		// Under XWayland the root window shows X clients only, so capturing it
		// would show the technician a desktop that is not the person's. The
		// desktop portal is the right way and is not built yet.
		return Platform{Name: "wayland", Display: os.Getenv("WAYLAND_DISPLAY"),
			Why: "Wayland desktop: screen sharing needs the desktop portal, which this helper does not support yet"}
	}
	if display == "" {
		return Platform{Name: "x11", Why: "no X display (DISPLAY is not set)"}
	}
	p := Platform{Name: "x11", Display: display}
	var whys []string
	if s, err := OpenX11Screen(); err != nil {
		whys = append(whys, "capture: "+err.Error())
	} else {
		p.Screen = s
	}
	if in, err := OpenX11Input(); err != nil {
		whys = append(whys, "input: "+err.Error())
	} else {
		p.Input = in
	}
	if ui, err := OpenX11UI(); err != nil {
		whys = append(whys, "ui: "+err.Error())
	} else {
		p.UI = ui
	}
	p.Why = strings.Join(whys, "; ")
	return p
}

// x11Screen captures the root window with GetImage.
type x11Screen struct {
	conn  *xgb.Conn
	root  xproto.Window
	bpp   int
	lsb   bool
	mu    sync.Mutex
	w, h  int
	sized time.Time
	last  uint32
}

// OpenX11Screen connects to $DISPLAY for capture.
func OpenX11Screen() (Screen, error) {
	conn, err := xgb.NewConn()
	if err != nil {
		return nil, err
	}
	setup := xproto.Setup(conn)
	scr := setup.DefaultScreen(conn)
	bpp := 0
	for _, f := range setup.PixmapFormats {
		if f.Depth == scr.RootDepth {
			bpp = int(f.BitsPerPixel)
		}
	}
	if bpp != 32 || scr.RootDepth < 24 {
		conn.Close()
		return nil, fmt.Errorf("unsupported display depth %d (%d bits per pixel); need 24-bit colour", scr.RootDepth, bpp)
	}
	s := &x11Screen{conn: conn, root: scr.Root, bpp: bpp, lsb: setup.ImageByteOrder == xproto.ImageOrderLSBFirst,
		w: int(scr.WidthInPixels), h: int(scr.HeightInPixels), sized: time.Now()}
	return s, nil
}

func (s *x11Screen) Size() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.sized) > 2*time.Second {
		if g, err := xproto.GetGeometry(s.conn, xproto.Drawable(s.root)).Reply(); err == nil {
			s.w, s.h = int(g.Width), int(g.Height)
		}
		s.sized = time.Now()
	}
	return s.w, s.h
}

// Capture grabs the root window in bands (a single 4K request is over 30 MB)
// and scales it into dst by sampling.
func (s *x11Screen) Capture(dst *image.RGBA) (bool, error) {
	w, h := s.Size()
	dw, dh := dst.Rect.Dx(), dst.Rect.Dy()
	if w <= 0 || h <= 0 || dw <= 0 || dh <= 0 {
		return false, errors.New("empty screen")
	}
	const band = 128
	for y0 := 0; y0 < h; y0 += band {
		bh := min(band, h-y0)
		// Which destination rows come from this band.
		dy0 := (y0*dh + h - 1) / h
		dy1 := ((y0+bh)*dh + h - 1) / h
		if dy0 >= dy1 {
			continue
		}
		reply, err := xproto.GetImage(s.conn, xproto.ImageFormatZPixmap, xproto.Drawable(s.root),
			0, int16(y0), uint16(w), uint16(bh), 0xffffffff).Reply()
		if err != nil {
			return false, err
		}
		stride := w * 4
		if len(reply.Data) < stride*bh {
			return false, errors.New("short image reply")
		}
		for dy := dy0; dy < dy1 && dy < dh; dy++ {
			sy := dy*h/dh - y0
			if sy < 0 || sy >= bh {
				continue
			}
			row := reply.Data[sy*stride:]
			out := dst.Pix[dy*dst.Stride:]
			for dx := 0; dx < dw; dx++ {
				sx := dx * w / dw
				p := row[sx*4 : sx*4+4]
				o := out[dx*4 : dx*4+4]
				if s.lsb {
					o[0], o[1], o[2] = p[2], p[1], p[0]
				} else {
					o[0], o[1], o[2] = p[1], p[2], p[3]
				}
				o[3] = 0xff
			}
		}
	}
	sum := crc32.ChecksumIEEE(dst.Pix)
	changed := sum != s.last
	s.last = sum
	return changed, nil
}

func (s *x11Screen) Close() error { s.conn.Close(); return nil }

// x11Input injects input with the XTEST extension.
type x11Input struct {
	conn   *xgb.Conn
	root   xproto.Window
	mu     sync.Mutex
	keymap map[uint32]xproto.Keycode
	// shifted marks keysyms the keymap produces only with Shift (column 1
	// of the core mapping), for TypeText.
	shifted map[uint32]bool
}

// OpenX11Input connects to $DISPLAY for input.
func OpenX11Input() (Input, error) {
	conn, err := xgb.NewConn()
	if err != nil {
		return nil, err
	}
	if err := xtest.Init(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("the XTEST extension is not available: %w", err)
	}
	setup := xproto.Setup(conn)
	in := &x11Input{conn: conn, root: setup.DefaultScreen(conn).Root}
	if err := in.loadKeymap(); err != nil {
		conn.Close()
		return nil, err
	}
	return in, nil
}

func (in *x11Input) loadKeymap() error {
	setup := xproto.Setup(in.conn)
	count := int(setup.MaxKeycode) - int(setup.MinKeycode) + 1
	reply, err := xproto.GetKeyboardMapping(in.conn, setup.MinKeycode, byte(count)).Reply()
	if err != nil {
		return err
	}
	per := int(reply.KeysymsPerKeycode)
	m := map[uint32]xproto.Keycode{}
	shifted := map[uint32]bool{}
	for col := 0; col < per; col++ {
		for i := 0; i < count; i++ {
			ks := uint32(reply.Keysyms[i*per+col])
			if ks == 0 {
				continue
			}
			if _, taken := m[ks]; !taken {
				m[ks] = xproto.Keycode(int(setup.MinKeycode) + i)
				if col == 1 {
					shifted[ks] = true
				}
			}
		}
	}
	in.mu.Lock()
	in.keymap = m
	in.shifted = shifted
	in.mu.Unlock()
	return nil
}

func (in *x11Input) fake(typ, detail byte, x, y int) error {
	return xtest.FakeInputChecked(in.conn, typ, detail, 0, in.root, int16(x), int16(y), 0).Check()
}

func (in *x11Input) Move(x, y int) error { return in.fake(xproto.MotionNotify, 0, x, y) }

func (in *x11Input) Button(b int, down bool) error {
	t := byte(xproto.ButtonRelease)
	if down {
		t = xproto.ButtonPress
	}
	return in.fake(t, byte(b), 0, 0)
}

func (in *x11Input) Scroll(steps int) error {
	b := byte(5)
	if steps < 0 {
		b, steps = 4, -steps
	}
	for i := 0; i < min(steps, 20); i++ {
		if err := in.fake(xproto.ButtonPress, b, 0, 0); err != nil {
			return err
		}
		if err := in.fake(xproto.ButtonRelease, b, 0, 0); err != nil {
			return err
		}
	}
	return nil
}

func (in *x11Input) Key(keysym uint32, down bool) error {
	in.mu.Lock()
	code, ok := in.keymap[keysym]
	in.mu.Unlock()
	if !ok {
		return fmt.Errorf("no key on this keyboard produces keysym %#x", keysym)
	}
	t := byte(xproto.KeyRelease)
	if down {
		t = xproto.KeyPress
	}
	return in.fake(t, byte(code), 0, 0)
}

// SecureAttention sends Ctrl+Alt+Del as key presses (gaps-p8). What the
// desktop does with the chord is its own choice.
func (in *x11Input) SecureAttention() error {
	chord := []uint32{0xffe3, 0xffe9, 0xffff} // Control_L, Alt_L, Delete
	for i, ks := range chord {
		if err := in.Key(ks, true); err != nil {
			for j := i - 1; j >= 0; j-- {
				_ = in.Key(chord[j], false)
			}
			return err
		}
	}
	for i := len(chord) - 1; i >= 0; i-- {
		_ = in.Key(chord[i], false)
	}
	return nil
}

// TypeText types text, holding Shift for the characters that need it.
// Characters no key on this keyboard produces are skipped.
func (in *x11Input) TypeText(text string) (int, error) {
	typed := 0
	var firstErr error
	for _, r := range text {
		ks := RuneKeysym(r)
		if ks == 0 {
			continue
		}
		in.mu.Lock()
		_, ok := in.keymap[ks]
		shift := in.shifted[ks]
		in.mu.Unlock()
		if !ok {
			if firstErr == nil {
				firstErr = fmt.Errorf("no key on this keyboard produces keysym %#x", ks)
			}
			continue
		}
		if shift {
			if err := in.Key(0xffe1, true); err != nil { // Shift_L
				return typed, err
			}
		}
		err := in.Key(ks, true)
		if err == nil {
			err = in.Key(ks, false)
		}
		if shift {
			_ = in.Key(0xffe1, false)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		typed++
	}
	return typed, firstErr
}

func (in *x11Input) Close() error { in.conn.Close(); return nil }
