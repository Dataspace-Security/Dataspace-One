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

var (
	procWTSQuerySessionInformationW = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = modWtsapi32.NewProc("WTSFreeMemory")
)

const (
	wtsUserName      = 5  // WTS_INFO_CLASS WTSUserName
	wtsSessionInfoEx = 25 // WTSSessionInfoEx
	// WTS_SESSIONSTATE_LOCK in WTSINFOEX_LEVEL1.SessionFlags.
	wtsSessionLocked = 0
)

// wtsQuery returns the buffer WTSQuerySessionInformationW filled for the
// session, or nil. The caller must free it with wtsFree.
func wtsQuery(session uintptr, class uintptr) (unsafe.Pointer, uint32) {
	var buf unsafe.Pointer
	var n uint32
	ret, _, _ := procWTSQuerySessionInformationW.Call(wtsCurrentServerHandle, session, class,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if ret == 0 {
		return nil, 0
	}
	return buf, n
}

func wtsFree(p unsafe.Pointer) { procWTSFreeMemory.Call(uintptr(p)) }

// showNoticePlatform sends the notice with bWait=FALSE: a successful return
// means WTSSendMessageW handed it to the target session, which is what counts
// as shown. It is never read as "the person read it". A session with no one
// signed in, or a locked screen, is reported as such instead of sending.
func showNoticePlatform(titleText, messageText string) NoticeReason {
	if procWTSGetActiveConsoleSessionI.Find() != nil || procWTSSendMessageW.Find() != nil ||
		procWTSQuerySessionInformationW.Find() != nil || procWTSFreeMemory.Find() != nil {
		return NoticeFailed
	}
	session, _, _ := procWTSGetActiveConsoleSessionI.Call()
	if uint32(session) == noActiveSession {
		return NoticeNoSession
	}
	buf, _ := wtsQuery(session, wtsUserName)
	if buf == nil {
		return NoticeNoSession
	}
	signedOut := *(*uint16)(buf) == 0
	wtsFree(buf)
	if signedOut {
		return NoticeNoSession
	}
	// WTSINFOEXW: Level, then WTSINFOEX_LEVEL1_W {SessionId, SessionState,
	// SessionFlags, ...}, so SessionFlags is the fourth 32-bit word.
	if buf, n := wtsQuery(session, wtsSessionInfoEx); buf != nil {
		locked := n >= 16 && *(*int32)(unsafe.Add(buf, 12)) == wtsSessionLocked
		wtsFree(buf)
		if locked {
			return NoticeLocked
		}
	}
	title, err := syscall.UTF16FromString(titleText)
	if err != nil {
		return NoticeFailed
	}
	msg, err := syscall.UTF16FromString(messageText)
	if err != nil {
		return NoticeFailed
	}
	var response uint32
	ret, _, _ := procWTSSendMessageW.Call(
		uintptr(wtsCurrentServerHandle), session,
		uintptr(unsafe.Pointer(&title[0])), uintptr((len(title)-1)*2),
		uintptr(unsafe.Pointer(&msg[0])), uintptr((len(msg)-1)*2),
		uintptr(mbOK|mbIconInformation|mbSetForeground),
		600, // seconds the box stays up
		uintptr(unsafe.Pointer(&response)),
		0, // bWait=FALSE: return once the message is delivered
	)
	if ret == 0 {
		return NoticeFailed
	}
	return NoticeShown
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
