//go:build linux || darwin

package sessionhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/desktop"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// cmdClipboard reads and clears the session's clipboard with the desktop's
// own tools, which every Linux desktop and every Mac has (or a package
// recommends): pbpaste/pbcopy on macOS; xclip or xsel where an X display is
// reachable (X11, and XWayland on GNOME, whose clipboard Mutter keeps in step
// with Wayland's); wl-paste/wl-copy on a Wayland desktop without one. There
// is no change counter to read, so Seq counts changes of content: a copy of
// the same text twice in a row is one copy.
//
// The clear is checked against the content, not under a lock: a copy made in
// the instant between the check and the clear is lost. The window is a
// process start long.
type cmdClipboard struct {
	read  []string
	clear []string
	// clearIn is what the clear command reads (pbcopy, xclip -i), or nil.
	clearIn []byte
	// types lists the clipboard's formats (to tell an image is on it), or
	// nil where the desktop has no way to.
	types []string
	run   func(ctx context.Context, argv []string, stdin []byte) ([]byte, error)

	mu    sync.Mutex
	seq   uint32
	hash  [32]byte
	text  []byte
	image bool
}

// errNoClipboardTool: no clipboard program for this desktop is installed.
var errNoClipboardTool = errors.New("no clipboard tool for this desktop (install xclip, xsel or wl-clipboard)")

// newCmdClipboard picks the tools for this session.
func newCmdClipboard() (*cmdClipboard, error) {
	have := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	c := &cmdClipboard{run: runCmd}
	switch {
	case runtime.GOOS == "darwin":
		c.read, c.clear, c.clearIn = []string{"pbpaste", "-Prefer", "txt"}, []string{"pbcopy"}, []byte{}
		c.types = []string{"/usr/bin/osascript", "-e", "clipboard info"}
	case os.Getenv("DISPLAY") != "" && have("xclip"):
		c.read = []string{"xclip", "-selection", "clipboard", "-o", "-t", "UTF8_STRING"}
		c.clear, c.clearIn = []string{"xclip", "-selection", "clipboard", "-i"}, []byte{}
		c.types = []string{"xclip", "-selection", "clipboard", "-o", "-t", "TARGETS"}
	case os.Getenv("DISPLAY") != "" && have("xsel"):
		c.read, c.clear = []string{"xsel", "--clipboard", "--output"}, []string{"xsel", "--clipboard", "--clear"}
	case os.Getenv("WAYLAND_DISPLAY") != "" && have("wl-paste") && have("wl-copy"):
		c.read, c.clear = []string{"wl-paste", "--no-newline", "--type", "text"}, []string{"wl-copy", "--clear"}
		c.types = []string{"wl-paste", "--list-types"}
	default:
		return nil, errNoClipboardTool
	}
	return c, nil
}

func runCmd(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- fixed clipboard tools
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.Output()
	if len(out) > sessionipc.MaxText {
		out = out[:sessionipc.MaxText]
	}
	return out, err
}

// Seq reads the clipboard and counts a change when its text differs. A
// clipboard with no text (an image, files, nothing) reads as empty.
func (c *cmdClipboard) Seq() uint32 {
	out, err := c.run(context.Background(), c.read, nil)
	if err != nil {
		out = nil // the tools fail on an empty or non-text clipboard
	}
	h := sha256.Sum256(out)
	image := false
	if len(out) == 0 && c.types != nil {
		// No text: is it an image? Only asked then, so a text clipboard
		// costs one process per poll, as before. Two images copied one
		// after the other with the same formats read as one change.
		if types, err := c.run(context.Background(), c.types, nil); err == nil && imageTypes(types) {
			image = true
			h = sha256.Sum256(append([]byte("image\x00"), types...))
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h != c.hash {
		c.hash, c.text, c.image = h, out, image
		c.seq++
		if c.seq == 0 {
			c.seq = 1
		}
	}
	return c.seq
}

// HasImage reports that the clipboard's last change was an image.
func (c *cmdClipboard) HasImage() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.image
}

func (c *cmdClipboard) Text() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.text...), len(c.text) > 0
}

// Foreground is the app with input focus where the desktop says (X11 and
// XWayland through xprop, macOS through lsappinfo), so a copy made in a
// desktop AI app is an ai_prompt; "" on a Wayland desktop with no X display.
func (c *cmdClipboard) Foreground() string { return desktop.Foreground(os.Environ()) }

// ClearIf empties the clipboard if it still holds the copy counted at seq.
func (c *cmdClipboard) ClearIf(seq uint32) bool {
	c.mu.Lock()
	want, at := c.hash, c.seq
	c.mu.Unlock()
	if at != seq {
		return false
	}
	out, err := c.run(context.Background(), c.read, nil)
	if err != nil || sha256.Sum256(out) != want {
		return false // something newer was copied meanwhile
	}
	if _, err := c.run(context.Background(), c.clear, c.clearIn); err != nil {
		return false
	}
	c.mu.Lock()
	c.hash, c.text = sha256.Sum256(nil), nil
	c.seq++
	c.mu.Unlock()
	return true
}
