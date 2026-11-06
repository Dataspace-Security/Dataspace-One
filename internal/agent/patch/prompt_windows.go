//go:build windows

package agent

import (
	"context"
	"fmt"
	"syscall"
	"unsafe"
)

// The agent runs as SYSTEM in session 0, which has no desktop. WTSSendMessageW
// is the supported way for a service to put a message box on a user's screen:
// the terminal service shows it in the target session, so no helper binary has
// to be launched into the user's session (no CreateProcessAsUser, no second
// executable to sign and ship).
//
// Yes = install now, No = defer. When there is no active console session, when
// the box times out or when any call fails, the result is NoAnswer, which the
// manager treats as "ask again later", never as consent to install.

var (
	modWtsapi32 = syscall.NewLazyDLL("wtsapi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procWTSSendMessageW             = modWtsapi32.NewProc("WTSSendMessageW")
	procWTSGetActiveConsoleSessionI = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
)

const (
	wtsCurrentServerHandle = 0
	noActiveSession        = 0xFFFFFFFF

	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconInformation = 0x00000040
	mbSystemModal     = 0x00001000
	mbSetForeground   = 0x00010000

	idOK      = 1
	idYes     = 6
	idNo      = 7
	idTimeout = 32000
)

// NewPrompter returns the WTSSendMessageW-based prompter.
func NewPrompter() Prompter { return wtsPrompter{} }

type wtsPrompter struct{}

// Ask shows the dialog in the active console session and waits up to
// promptTimeout for an answer.
func (wtsPrompter) Ask(ctx context.Context, p Prompt) (Choice, error) {
	if err := ctx.Err(); err != nil {
		return NoAnswer, err
	}
	type answer struct {
		c   Choice
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		c, err := wtsAsk(p)
		ch <- answer{c, err}
	}()
	select {
	case a := <-ch:
		return a.c, a.err
	case <-ctx.Done():
		// The box stays up until its own timeout; the answer is dropped.
		return NoAnswer, ctx.Err()
	}
}

func wtsAsk(p Prompt) (Choice, error) {
	if err := procWTSGetActiveConsoleSessionI.Find(); err != nil {
		return NoAnswer, err
	}
	if err := procWTSSendMessageW.Find(); err != nil {
		return NoAnswer, err
	}
	session, _, _ := procWTSGetActiveConsoleSessionI.Call()
	if uint32(session) == noActiveSession {
		return NoAnswer, fmt.Errorf("no active console session")
	}

	title, err := syscall.UTF16FromString(p.Title)
	if err != nil {
		return NoAnswer, err
	}
	msg, err := syscall.UTF16FromString(p.Message)
	if err != nil {
		return NoAnswer, err
	}
	style := uintptr(mbIconInformation | mbSystemModal | mbSetForeground)
	if p.CanDefer {
		style |= mbYesNo
	} else {
		style |= mbOK
	}

	var response uint32
	// Lengths are in bytes and exclude the terminating NUL.
	ret, _, callErr := procWTSSendMessageW.Call(
		uintptr(wtsCurrentServerHandle),
		session,
		uintptr(unsafe.Pointer(&title[0])), uintptr((len(title)-1)*2),
		uintptr(unsafe.Pointer(&msg[0])), uintptr((len(msg)-1)*2),
		style,
		uintptr(promptTimeout/1e9), // seconds
		uintptr(unsafe.Pointer(&response)),
		1, // bWait: block until the user answers or the timeout passes
	)
	if ret == 0 {
		return NoAnswer, fmt.Errorf("WTSSendMessageW: %w", callErr)
	}
	return choiceFromResponse(response, p.CanDefer), nil
}

// choiceFromResponse maps the dialog's response code. Anything but an explicit
// Yes or No (a timeout, an async return, a closed session) is NoAnswer.
func choiceFromResponse(resp uint32, canDefer bool) Choice {
	if !canDefer {
		return NoAnswer
	}
	switch resp {
	case idYes:
		return InstallNow
	case idNo:
		return Defer
	}
	return NoAnswer
}
