//go:build linux

package remotehelper

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

// The card, banner and frame as plain X windows, drawn with the core
// protocol so the helper needs no toolkit and no C library.
//
// All three are override-redirect windows: the window manager does not
// decorate, move, minimise or stack them below other windows, and the
// banner and frame are re-raised every second so nothing can sit on top of
// them for long. The banner has no close button; the only way to take it
// down is Disconnect, which ends the session.

const (
	colAmber   = 0xF59E0B
	colAmberDk = 0xB45309
	colRed     = 0xDC2626
	colInk     = 0x111827
	colMuted   = 0x4B5563
	colWhite   = 0xFFFFFF
	colPaper   = 0xFFFBEB
	colGreen   = 0x15803D
	colGrey    = 0xE5E7EB
	colBlue    = 0x1D4ED8
)

type x11UI struct {
	conn   *xgb.Conn
	scr    *xproto.ScreenInfo
	font   xproto.Font
	bold   xproto.Font
	wide   bool // the fonts are iso10646: draw with ImageText16
	ascent int
	charW  int
	lineH  int

	mu   sync.Mutex
	wins map[xproto.Window]*xwin
}

type button struct {
	x, y, w, h int
	label      string
	bg, fg     uint32
	onClick    func()
}

type xwin struct {
	// mu serialises painting and hit-testing: the event loop redraws on
	// Expose and reads the buttons on a click while a state change
	// redraws from another goroutine.
	mu      sync.Mutex
	ui      *x11UI
	id      xproto.Window
	gc      xproto.Gcontext
	w, h    int
	paint   func(*xwin)
	buttons []button
}

// OpenX11UI connects to $DISPLAY for the card, banner and frame.
func OpenX11UI() (UI, error) {
	conn, err := xgb.NewConn()
	if err != nil {
		return nil, err
	}
	setup := xproto.Setup(conn)
	scr := setup.DefaultScreen(conn)
	if scr.RootDepth < 24 {
		conn.Close()
		return nil, fmt.Errorf("unsupported display depth %d", scr.RootDepth)
	}
	ui := &x11UI{conn: conn, scr: scr, wins: map[xproto.Window]*xwin{}}
	if err := ui.loadFonts(); err != nil {
		conn.Close()
		return nil, err
	}
	go ui.events()
	return ui, nil
}

func (ui *x11UI) openFont(names ...string) (xproto.Font, string, error) {
	for _, n := range names {
		fid, err := xproto.NewFontId(ui.conn)
		if err != nil {
			return 0, "", err
		}
		if err := xproto.OpenFontChecked(ui.conn, fid, uint16(len(n)), n).Check(); err == nil {
			return fid, n, nil
		}
	}
	return 0, "", fmt.Errorf("no usable X font (tried %s)", strings.Join(names, ", "))
}

func (ui *x11UI) loadFonts() error {
	regular, name, err := ui.openFont(
		"-misc-fixed-medium-r-normal--15-140-75-75-c-90-iso10646-1",
		"-misc-fixed-medium-r-normal--13-120-75-75-c-70-iso10646-1",
		"-*-fixed-medium-r-*-*-14-*-*-*-*-*-iso10646-1",
		"fixed")
	if err != nil {
		return err
	}
	ui.font = regular
	ui.wide = strings.HasSuffix(name, "iso10646-1")
	ui.bold = regular
	if ui.wide {
		if b, _, err := ui.openFont(
			"-misc-fixed-bold-r-normal--15-140-75-75-c-90-iso10646-1",
			"-misc-fixed-bold-r-normal--13-120-75-75-c-70-iso10646-1"); err == nil {
			ui.bold = b
		}
	}
	q, err := xproto.QueryFont(ui.conn, xproto.Fontable(ui.font)).Reply()
	if err != nil {
		return err
	}
	ui.ascent = int(q.FontAscent)
	ui.charW = max(int(q.MaxBounds.CharacterWidth), 6)
	ui.lineH = int(q.FontAscent+q.FontDescent) + 4
	return nil
}

func (ui *x11UI) events() {
	for {
		ev, err := ui.conn.WaitForEvent()
		if ev == nil && err == nil {
			return
		}
		if err != nil {
			continue
		}
		switch e := ev.(type) {
		case xproto.ExposeEvent:
			if e.Count == 0 {
				if w := ui.win(e.Window); w != nil {
					w.redraw()
				}
			}
		case xproto.ButtonPressEvent:
			if w := ui.win(e.Event); w != nil && e.Detail == 1 {
				w.click(int(e.EventX), int(e.EventY))
			}
		}
	}
}

func (ui *x11UI) win(id xproto.Window) *xwin {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	return ui.wins[id]
}

func (ui *x11UI) Close() error { ui.conn.Close(); return nil }

func (ui *x11UI) screenSize() (int, int) {
	if g, err := xproto.GetGeometry(ui.conn, xproto.Drawable(ui.scr.Root)).Reply(); err == nil {
		return int(g.Width), int(g.Height)
	}
	return int(ui.scr.WidthInPixels), int(ui.scr.HeightInPixels)
}

// newWindow makes an override-redirect window that is not yet mapped.
func (ui *x11UI) newWindow(x, y, w, h int, bg uint32, paint func(*xwin)) (*xwin, error) {
	id, err := xproto.NewWindowId(ui.conn)
	if err != nil {
		return nil, err
	}
	err = xproto.CreateWindowChecked(ui.conn, ui.scr.RootDepth, id, ui.scr.Root,
		int16(x), int16(y), uint16(w), uint16(h), 0, xproto.WindowClassInputOutput, ui.scr.RootVisual,
		xproto.CwBackPixel|xproto.CwOverrideRedirect|xproto.CwEventMask,
		[]uint32{bg, 1, xproto.EventMaskExposure | xproto.EventMaskButtonPress}).Check()
	if err != nil {
		return nil, err
	}
	gc, err := xproto.NewGcontextId(ui.conn)
	if err != nil {
		return nil, err
	}
	xproto.CreateGC(ui.conn, gc, xproto.Drawable(id), xproto.GcForeground|xproto.GcBackground|xproto.GcFont,
		[]uint32{colInk, bg, uint32(ui.font)})
	title := "DSS ONE remote support"
	if atom, err := xproto.InternAtom(ui.conn, false, uint16(len("WM_NAME")), "WM_NAME").Reply(); err == nil {
		xproto.ChangeProperty(ui.conn, xproto.PropModeReplace, id, atom.Atom, xproto.AtomString, 8,
			uint32(len(title)), []byte(title))
	}
	xw := &xwin{ui: ui, id: id, gc: gc, w: w, h: h, paint: paint}
	ui.mu.Lock()
	ui.wins[id] = xw
	ui.mu.Unlock()
	return xw, nil
}

func (w *xwin) show() {
	xproto.MapWindow(w.ui.conn, w.id)
	w.raise()
}

func (w *xwin) raise() {
	xproto.ConfigureWindow(w.ui.conn, w.id, xproto.ConfigWindowStackMode, []uint32{xproto.StackModeAbove})
}

func (w *xwin) destroy() {
	w.ui.mu.Lock()
	delete(w.ui.wins, w.id)
	w.ui.mu.Unlock()
	xproto.DestroyWindow(w.ui.conn, w.id)
	xproto.FreeGC(w.ui.conn, w.gc)
}

func (w *xwin) redraw() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buttons = w.buttons[:0]
	if w.paint != nil {
		w.paint(w)
	}
	for _, b := range w.buttons {
		w.fill(b.bg, b.x, b.y, b.w, b.h)
		tw := utf8.RuneCountInString(b.label) * w.ui.charW
		w.text(true, b.fg, b.bg, b.x+(b.w-tw)/2, b.y+(b.h-w.ui.lineH)/2+w.ui.ascent+2, b.label)
	}
}

func (w *xwin) click(x, y int) {
	w.mu.Lock()
	var hit func()
	for _, b := range w.buttons {
		if x >= b.x && x < b.x+b.w && y >= b.y && y < b.y+b.h && b.onClick != nil {
			hit = b.onClick
			break
		}
	}
	w.mu.Unlock()
	if hit != nil {
		hit()
	}
}

func (w *xwin) fill(color uint32, x, y, width, height int) {
	xproto.ChangeGC(w.ui.conn, w.gc, xproto.GcForeground, []uint32{color})
	xproto.PolyFillRectangle(w.ui.conn, xproto.Drawable(w.id), w.gc,
		[]xproto.Rectangle{{X: int16(x), Y: int16(y), Width: uint16(width), Height: uint16(height)}})
}

func (w *xwin) circle(color uint32, x, y, d int) {
	xproto.ChangeGC(w.ui.conn, w.gc, xproto.GcForeground, []uint32{color})
	xproto.PolyFillArc(w.ui.conn, xproto.Drawable(w.id), w.gc,
		[]xproto.Arc{{X: int16(x), Y: int16(y), Width: uint16(d), Height: uint16(d), Angle1: 0, Angle2: 360 * 64}})
}

// text draws one line at baseline y, cut to fit the window.
func (w *xwin) text(bold bool, fg, bg uint32, x, y int, s string) {
	maxChars := (w.w - x - 8) / w.ui.charW
	if maxChars <= 0 {
		return
	}
	s = clip(s, maxChars)
	font := w.ui.font
	if bold {
		font = w.ui.bold
	}
	xproto.ChangeGC(w.ui.conn, w.gc, xproto.GcForeground|xproto.GcBackground|xproto.GcFont, []uint32{fg, bg, uint32(font)})
	if w.ui.wide {
		var chars []xproto.Char2b
		for _, r := range s {
			if r > 0xffff {
				r = '?'
			}
			chars = append(chars, xproto.Char2b{Byte1: byte(r >> 8), Byte2: byte(r)})
		}
		if len(chars) > 255 {
			chars = chars[:255]
		}
		xproto.ImageText16(w.ui.conn, byte(len(chars)), xproto.Drawable(w.id), w.gc, int16(x), int16(y), chars)
		return
	}
	var b strings.Builder
	for _, r := range s {
		if r > 0xff {
			r = '?'
		}
		b.WriteByte(byte(r))
	}
	t := b.String()
	if len(t) > 255 {
		t = t[:255]
	}
	xproto.ImageText8(w.ui.conn, byte(len(t)), xproto.Drawable(w.id), w.gc, int16(x), int16(y), t)
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

// wrap breaks s into lines of at most n characters, at spaces where it can.
func wrap(s string, n, maxLines int) []string {
	var out []string
	words := strings.Fields(s)
	line := ""
	for _, word := range words {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= n:
			line += " " + word
		default:
			out = append(out, line)
			line = word
		}
	}
	if line != "" {
		out = append(out, line)
	}
	if len(out) > maxLines {
		out = out[:maxLines]
		out[maxLines-1] = clip(out[maxLines-1]+" …", n)
	}
	return out
}

// --- The card --------------------------------------------------------------------

func (ui *x11UI) Ask(ctx context.Context, card Card) (bool, error) {
	sw, sh := ui.screenSize()
	cw := min(560, sw-20)
	charsPerLine := (cw - 40) / ui.charW
	reason := wrap("Reason: "+firstOf(card.Reason, ""), charsPerLine, 3)
	if card.Reason == "" {
		reason = nil
	}
	lines := 8 + len(reason)
	if card.Recorded {
		lines++
	}
	ch := 120 + lines*ui.lineH
	deadline, _ := ctx.Deadline()

	answer := make(chan bool, 1)
	var mu sync.Mutex
	remaining := card.Timeout
	paint := func(w *xwin) {
		mu.Lock()
		left := remaining
		mu.Unlock()
		w.fill(colPaper, 0, 0, w.w, w.h)
		w.fill(colAmber, 0, 0, w.w, 8)
		y := 8 + 28
		w.text(true, colInk, colPaper, 20, y, "Remote support request")
		y += 16
		// The technician: initials in a circle, then who and from where.
		w.circle(colBlue, 20, y, 48)
		ini := card.Technician.Initials
		w.text(true, colWhite, colBlue, 20+24-utf8.RuneCountInString(ini)*ui.charW/2, y+24+ui.ascent/2-1, ini)
		w.text(true, colInk, colPaper, 84, y+ui.ascent+4, card.Technician.Name)
		w.text(false, colMuted, colPaper, 84, y+ui.ascent+4+ui.lineH, card.Technician.Organisation+" · "+card.Technician.Email)
		w.text(false, colMuted, colPaper, 84, y+ui.ascent+4+2*ui.lineH, "Verified by your organisation's DSS ONE")
		y += 48 + ui.lineH + 12
		for _, l := range reason {
			w.text(false, colInk, colPaper, 20, y, l)
			y += ui.lineH
		}
		if card.Ticket != "" {
			w.text(false, colInk, colPaper, 20, y, "Ticket: "+card.Ticket)
			y += ui.lineH
		}
		y += 4
		w.text(false, colInk, colPaper, 20, y, "They want to see your screen to help you.")
		y += ui.lineH
		if card.AsksControl {
			w.text(false, colInk, colPaper, 20, y, "Your mouse and keyboard stay yours unless you allow it.")
		} else {
			w.text(false, colInk, colPaper, 20, y, "They will not be able to use your mouse or keyboard.")
		}
		y += ui.lineH
		if card.Recorded {
			w.text(true, colAmberDk, colPaper, 20, y, fmt.Sprintf("This session will be recorded and kept for %d days.", card.RecordingRetention))
			y += ui.lineH
		}
		w.text(false, colMuted, colPaper, 20, y, fmt.Sprintf("No answer in %d s means no.", max(left, 0)))

		bw, bh := 120, 34
		w.buttons = append(w.buttons,
			button{x: w.w - 20 - bw, y: w.h - 20 - bh, w: bw, h: bh, label: "Allow", bg: colGreen, fg: colWhite,
				onClick: func() { trySend(answer, true) }},
			button{x: w.w - 20 - 2*bw - 12, y: w.h - 20 - bh, w: bw, h: bh, label: "Deny", bg: colGrey, fg: colInk,
				onClick: func() { trySend(answer, false) }},
		)
	}
	win, err := ui.newWindow((sw-cw)/2, max((sh-ch)/3, 10), cw, ch, colPaper, paint)
	if err != nil {
		return false, err
	}
	defer win.destroy()
	win.show()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case ok := <-answer:
			return ok, nil
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return false, ErrNoAnswer
			}
			return false, ctx.Err()
		case <-tick.C:
			mu.Lock()
			if !deadline.IsZero() {
				remaining = int(time.Until(deadline).Round(time.Second) / time.Second)
			} else {
				remaining--
			}
			mu.Unlock()
			win.raise()
			win.redraw()
		}
	}
}

func trySend(ch chan bool, v bool) {
	select {
	case ch <- v:
	default:
	}
}

// --- The banner and frame ----------------------------------------------------------

type x11Banner struct {
	ui    *x11UI
	info  BannerInfo
	ev    BannerEvents
	bar   *xwin
	edges []*xwin

	mu    sync.Mutex
	state string
	stop  chan struct{}
	once  sync.Once
}

const frameWidth = 4

func (ui *x11UI) ShowBanner(info BannerInfo, ev BannerEvents) (Banner, error) {
	sw, sh := ui.screenSize()
	b := &x11Banner{ui: ui, info: info, ev: ev, state: BannerWaitingConnect, stop: make(chan struct{})}
	bw := min(1000, sw-40)
	bar, err := ui.newWindow((sw-bw)/2, frameWidth+2, bw, 40, colAmber, b.paint)
	if err != nil {
		return nil, err
	}
	b.bar = bar
	for _, r := range [][4]int{
		{0, 0, sw, frameWidth}, {0, sh - frameWidth, sw, frameWidth},
		{0, 0, frameWidth, sh}, {sw - frameWidth, 0, frameWidth, sh},
	} {
		e, err := ui.newWindow(r[0], r[1], r[2], r[3], colAmber, nil)
		if err != nil {
			b.Close()
			return nil, err
		}
		b.edges = append(b.edges, e)
	}
	for _, e := range b.edges {
		e.show()
	}
	bar.show()
	go b.keepOnTop()
	return b, nil
}

func (b *x11Banner) keepOnTop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-t.C:
			for _, e := range b.edges {
				e.raise()
			}
			b.bar.raise()
		}
	}
}

func (b *x11Banner) SetState(state string) {
	b.mu.Lock()
	b.state = state
	b.mu.Unlock()
	color := uint32(colAmber)
	if state == BannerControlling {
		color = colRed
	}
	for _, e := range b.edges {
		xproto.ChangeWindowAttributes(b.ui.conn, e.id, xproto.CwBackPixel, []uint32{color})
		xproto.ClearArea(b.ui.conn, false, e.id, 0, 0, 0, 0)
	}
	b.bar.redraw()
}

func (b *x11Banner) paint(w *xwin) {
	b.mu.Lock()
	state := b.state
	b.mu.Unlock()
	bg := uint32(colAmber)
	fg := uint32(colInk)
	if state == BannerControlling {
		bg, fg = colRed, colWhite
	}
	w.fill(bg, 0, 0, w.w, w.h)
	who := b.info.Technician.Name
	if b.info.Technician.Organisation != "" {
		who += " (" + b.info.Technician.Organisation + ")"
	}
	var msg string
	switch state {
	case BannerWaitingConnect:
		msg = "Remote session: connecting " + who + "…"
	case BannerControlAsked:
		msg = who + " asks to use your mouse and keyboard"
	case BannerControlling:
		msg = who + " can see and control your screen"
	default:
		msg = who + " can see your screen"
	}
	if b.info.Recorded {
		msg += " · recorded"
	}
	type spec struct {
		label  string
		bg, fg uint32
		click  func()
	}
	var specs []spec
	switch state {
	case BannerControlAsked:
		specs = append(specs, spec{"Allow control", colGreen, colWhite, b.ev.AllowControl},
			spec{"No", colGrey, colInk, b.ev.DenyControl})
	case BannerControlling:
		specs = append(specs, spec{"Stop control", colWhite, colInk, b.ev.StopControl})
	}
	specs = append(specs, spec{"Disconnect", colInk, colWhite, b.ev.Disconnect})
	x := w.w - 6
	for i := len(specs) - 1; i >= 0; i-- {
		s := specs[i]
		bw := (utf8.RuneCountInString(s.label)+3)*b.ui.charW + 8
		x -= bw
		w.buttons = append(w.buttons, button{x: x, y: 5, w: bw, h: w.h - 10, label: s.label, bg: s.bg, fg: s.fg, onClick: s.click})
		x -= 6
	}
	// The text gets what the buttons leave.
	saved := w.w
	w.w = x
	// A dot, drawn rather than typed: the core fonts may lack the glyph.
	w.circle(fg, 12, w.h/2-5, 10)
	w.text(true, fg, bg, 30, (w.h-b.ui.lineH)/2+b.ui.ascent+2, msg)
	w.w = saved
}

func (b *x11Banner) Close() {
	b.once.Do(func() {
		close(b.stop)
		if b.bar != nil {
			b.bar.destroy()
		}
		for _, e := range b.edges {
			e.destroy()
		}
		b.ui.conn.Sync()
	})
}
