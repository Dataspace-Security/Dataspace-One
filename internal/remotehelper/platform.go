// Package remotehelper is dssone-remote-helper: the part of remote connect
// that runs in the person's own desktop session.
//
// It asks the person (the verified technician card, default no after a
// minute), shows an always-visible banner with a Disconnect button and a
// coloured frame round the screen for as long as a session lasts, captures
// the screen, injects input once -- and only while -- the person has granted
// control, and runs the WebRTC peer the technician's browser connects to.
// The agent service (internal/agent/remote) verified the grant before any of
// this is asked; see internal/remoteipc for why the work is split.
//
// What it deliberately never does: hide itself (there is no tray icon to
// hide in, and the banner cannot be dismissed without ending the session),
// blank the screen, or act on input the person has not allowed.
//
// # Platforms
//
//   - Linux, X11: works. Capture with GetImage on the root window, input with
//     the XTEST extension, and the card, banner and frame drawn as X windows,
//     all through a pure-Go X11 client (github.com/jezek/xgb), so the helper
//     is one static binary.
//   - Linux, Wayland: not started. Capture there needs the desktop portal's
//     ScreenCast with its own consent dialog, which fits the model but is
//     separate work; the helper says so and the agent refuses sessions.
//   - Windows: capture (GDI BitBlt) and input (SendInput) compile and have
//     never run; the card and banner are not built, so the helper reports no
//     UI and the agent refuses every session there.
//   - macOS: not started (ScreenCaptureKit needs native code).
package remotehelper

import (
	"context"
	"errors"
	"image"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Screen captures the desktop.
type Screen interface {
	// Size is the desktop's size in pixels.
	Size() (w, h int)
	// Capture grabs the whole desktop into dst, scaled to dst's bounds. It
	// returns false when the picture is the same as the last one.
	Capture(dst *image.RGBA) (changed bool, err error)
	Close() error
}

// Input drives the desktop. Coordinates are desktop pixels.
type Input interface {
	Move(x, y int) error
	// Button presses or releases a mouse button: 1 left, 2 middle, 3 right.
	Button(button int, down bool) error
	// Scroll moves the wheel: positive is down.
	Scroll(steps int) error
	// Key presses or releases the key that produces keysym (X11 keysyms are
	// the common currency; see keys.go).
	Key(keysym uint32, down bool) error
	Close() error
}

// Card is the verified technician card the person is shown.
type Card struct {
	Technician protocol.RemoteTechnician
	Reason     string
	Ticket     string
	// AsksControl says the technician may go on to ask for control; the
	// card says control is a separate question.
	AsksControl        bool
	Recorded           bool
	RecordingRetention int
	// Timeout is how long the card waits. No answer is no.
	Timeout int // seconds
}

// BannerInfo is what the banner says.
type BannerInfo struct {
	Technician protocol.RemoteTechnician
	Reason     string
	Unattended bool
	Recorded   bool
}

// BannerEvents are the person's clicks on the banner. Each is called on the
// UI's own goroutine and must not block.
type BannerEvents struct {
	Disconnect   func()
	AllowControl func()
	DenyControl  func()
	StopControl  func()
}

// Banner states.
const (
	BannerViewing        = "viewing"
	BannerControlAsked   = "control_asked"
	BannerControlling    = "controlling"
	BannerWaitingConnect = "connecting"
)

// Banner is a banner on screen, with its frame.
type Banner interface {
	SetState(state string)
	Close()
}

// UI shows the card, the banner and the frame.
type UI interface {
	// Ask shows the card and waits for an answer. The context's deadline is
	// the card's; reaching it is ErrNoAnswer.
	Ask(ctx context.Context, card Card) (bool, error)
	ShowBanner(info BannerInfo, ev BannerEvents) (Banner, error)
	Close() error
}

// ErrNoAnswer is a card nobody answered.
var ErrNoAnswer = errors.New("remotehelper: no answer")

// Platform is what this desktop can do.
type Platform struct {
	Name    string
	Display string
	Screen  Screen
	Input   Input
	UI      UI
	// Why says what is missing, when something is.
	Why string
}

// Close releases whatever was opened.
func (p Platform) Close() {
	if p.Screen != nil {
		p.Screen.Close()
	}
	if p.Input != nil {
		p.Input.Close()
	}
	if p.UI != nil {
		p.UI.Close()
	}
}
