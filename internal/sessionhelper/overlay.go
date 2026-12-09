package sessionhelper

import (
	"strings"
	"time"
)

// The screen watermark (PRD 37): a line naming the person, the device and
// the time, repeated across every screen, always on top, letting every click
// through. It is drawn by this helper because only a process in the person's
// own session can draw on their screen. It deters a photograph of the
// screen and marks a screenshot with who took it; it stops nothing, and a
// person who can end their own processes can end this one (the agent then
// records nothing about it -- see docs/SUPPORT_MATRIX.md).
//
// The agent decides whether to show it (a policy on the screenshot channel
// with watermark on) and sends the line; each platform's overlay adds the
// time and keeps it current:
//
//   - Windows: a layered, click-through, topmost window over the virtual
//     screen (overlay_windows.go).
//   - Linux: an X11 window shaped to the text itself, so it needs no
//     compositor, with an empty input shape (overlay_x11_linux.go). A
//     Wayland session with no X display has no way for one app to draw over
//     the others, and shows nothing.
//   - macOS: a borderless, transparent window per screen at screen-saver
//     level, drawn by osascript's JavaScript bridge to AppKit, so the helper
//     needs no C (overlay_darwin.go).

// OverlayText is the line shown: the agent's text and the minute.
func OverlayText(base string, now time.Time) string {
	base = strings.TrimSpace(base)
	at := now.Format("2006-01-02 15:04")
	if base == "" {
		return at
	}
	return base + " · " + at
}

// asciiLine is text for a font with only ASCII glyphs (the X core fonts).
func asciiLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '·':
			b.WriteByte('-')
		case r < 0x20 || r > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// tiles is where the line is drawn on a w by h screen: a grid, every other
// row shifted, so a crop of any part of the screen still carries it.
func tiles(w, h, lineW int) [][2]int {
	if lineW < 100 {
		lineW = 100
	}
	stepX, stepY := lineW+160, 180
	var out [][2]int
	for row, y := 0, 90; y < h; row, y = row+1, y+stepY {
		off := 0
		if row%2 == 1 {
			off = stepX / 2
		}
		for x := 40 - off; x < w; x += stepX {
			out = append(out, [2]int{x, y})
		}
	}
	return out
}

// imageTypes reads a format list (X TARGETS, wl-paste --list-types, or
// AppleScript's clipboard info) for an image.
func imageTypes(types []byte) bool {
	t := string(types)
	return strings.Contains(t, "image/") || strings.Contains(t, "PNGf") || strings.Contains(t, "TIFF")
}
