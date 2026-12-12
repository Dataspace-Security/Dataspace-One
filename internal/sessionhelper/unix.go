//go:build linux || darwin

package sessionhelper

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// ErrUnsupportedText is why New returns nil: no clipboard tool here.
const ErrUnsupportedText = "no clipboard tool for this desktop (install xclip, xsel or wl-clipboard)"

// New is the helper for this desktop session: the clipboard through the
// desktop's own tools, the agent's session socket (refused unless served by
// root or this user), and a desktop notification for a block. Nil when the
// desktop has no clipboard tool.
func New(log *slog.Logger) *Helper {
	clip, err := newCmdClipboard()
	if err != nil {
		return nil
	}
	return &Helper{
		Clip:   clip,
		Poll:   750 * time.Millisecond,
		Dial:   dialAgent,
		Notify: OneAtATime(notify),
		// The foreground costs a process start here: read it every 3 s to
		// notice focus moving to a Remote Desktop client.
		FocusEvery: 4,
		Overlay:    newOverlay(),
		Log:        log,
	}
}

// sessionEndpoints is every place the agent's session channel may be, the
// system agent's first. No data directory is named: the helper runs as the
// signed-in user, who cannot read the system agent's 0700 data directory, so
// config.DefaultDataDir would decide the agent is per-user and look only in the
// user's own directory -- and never find a system agent's channel.
func sessionEndpoints() []string {
	return browser.NamedEndpoints("", sessionipc.SocketName)
}

func dialAgent() (net.Conn, error) {
	var last error = errors.New("the agent's session channel is not open")
	for _, ep := range sessionEndpoints() {
		c, err := browser.DialEndpoint(ep, 5*time.Second)
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// notify shows the block on the desktop: a macOS notification, or a Linux
// desktop notification (a dialog where there is no notification service).
func notify(msg string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if runtime.GOOS == "darwin" {
		script := `display notification ` + quoteAS(msg) + ` with title "Copy blocked by DSS ONE"`
		_ = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Run() // #nosec G204 -- a fixed program; the text is quoted
		return
	}
	for _, c := range [][]string{
		{"notify-send", "--app-name=DSS ONE", "--urgency=normal", "Copy blocked by DSS ONE", msg},
		{"zenity", "--warning", "--title=Copy blocked by DSS ONE", "--text=" + msg},
		{"kdialog", "--title", "Copy blocked by DSS ONE", "--sorry", msg},
	} {
		if p, err := exec.LookPath(c[0]); err == nil {
			_ = exec.CommandContext(ctx, p, c[1:]...).Run() // #nosec G204 -- fixed programs; the text is an argument
			return
		}
	}
}

func quoteAS(s string) string {
	out := []rune{'"'}
	for _, r := range s {
		if r == '"' || r == '\\' {
			out = append(out, '\\')
		}
		out = append(out, r)
	}
	return string(append(out, '"'))
}

// lockFile is held for the helper's life: a second copy in the same session
// (an autostart entry run twice) finds it taken and exits.
var lockFile *os.File

// Claim makes this the person's only helper.
func Claim() bool {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	path := filepath.Join(dir, "dssone-session-"+strconv.Itoa(os.Getuid())+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G703 G304 -- the person's own runtime folder
	if err != nil {
		return true // cannot tell: run
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return false
	}
	lockFile = f
	return true
}
