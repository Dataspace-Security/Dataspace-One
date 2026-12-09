//go:build windows

package sessionhelper

import (
	"log/slog"
	"net"
	"time"

	"golang.org/x/sys/windows"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// ErrUnsupportedText: New never returns nil on Windows.
const ErrUnsupportedText = ""

type winClip struct{}

func (winClip) Seq() uint32             { return collectors.ClipboardSequence() }
func (winClip) Text() ([]byte, bool)    { return collectors.ReadClipboardText() }
func (winClip) Foreground() string      { return collectors.ForegroundProcess() }
func (winClip) ClearIf(seq uint32) bool { return collectors.ClearClipboardIf(seq) }

// New is the helper for this Windows session: the real clipboard, the
// agent's session pipe (refused unless owned by SYSTEM, Administrators or
// this user), and a message box for a block.
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change. See docs/AGENT.md.
func New(log *slog.Logger) *Helper {
	return &Helper{
		Clip: winClip{},
		Dial: func() (net.Conn, error) {
			return browser.DialTrustedPipe(sessionipc.PipeName, 5*time.Second)
		},
		Notify: OneAtATime(notify),
		Log:    log,
	}
}

func notify(msg string) {
	title, _ := windows.UTF16PtrFromString("Copy blocked by DSS ONE")
	text, _ := windows.UTF16PtrFromString(msg)
	_, _ = windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
}

// Claim makes this the session's only helper: a second copy (a sign-in
// entry run twice, a person starting it by hand) exits. The mutex is local to
// the session and released when the process ends.
func Claim() bool {
	name, _ := windows.UTF16PtrFromString(`Local\DataspaceOneSession`)
	h, err := windows.CreateMutex(nil, false, name)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return false
	}
	return err == nil
}
