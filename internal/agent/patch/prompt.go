package agent

import (
	"context"
	"errors"
	"time"
)

// The end-user prompt. When a patch is staged and the deployment lets the user
// choose, the agent asks "install now or later?" on the user's screen.
//
// A prompt is a request for CONSENT, never a requirement: NoAnswer (nobody at
// the console, the dialog timed out, any API error, an unsupported OS) behaves
// like a deferral that does not move the clock. It is never read as "yes", so
// an unattended machine installs only at the deadline or on an admin trigger.
//
// Windows implements Prompter in the service itself with WTSSendMessageW, which
// shows a message box in the active console session from SYSTEM, so no
// user-session helper binary and no CreateProcessAsUser are needed
// (prompt_windows.go). macOS and Linux ship a documented stub that reports
// ErrPromptUnsupported (prompt_other.go): the admin trigger and the deadline
// auto-install work there unchanged.

// Choice is the user's answer.
type Choice int

const (
	// NoAnswer: nobody answered (no session, timeout, error, unsupported).
	NoAnswer Choice = iota
	// InstallNow: the user agreed to install now.
	InstallNow
	// Defer: the user asked to be reminded later.
	Defer
)

func (c Choice) String() string {
	switch c {
	case InstallNow:
		return "install_now"
	case Defer:
		return "defer"
	}
	return "no_answer"
}

// Prompt is what the user is shown.
type Prompt struct {
	Title   string
	Message string
	// DeadlineAt is when the install becomes mandatory (zero: no deadline).
	DeadlineAt time.Time
	// CanDefer: the user may postpone. False shows an informational notice
	// only ("will install at the deadline") and any answer is NoAnswer.
	CanDefer bool
}

// Prompter asks the user. Ask blocks until the user answers or the dialog times
// out; it must honour ctx where the OS lets it.
type Prompter interface {
	Ask(ctx context.Context, p Prompt) (Choice, error)
}

// ErrPromptUnsupported is returned by the stub Prompter on OSes without a local
// prompt implementation.
var ErrPromptUnsupported = errors.New("patch prompt: not supported on this OS")

// promptTimeout is how long the dialog waits for an answer.
const promptTimeout = 60 * time.Minute

// NoticeReason says why a notice was or was not shown on the device. Empty means
// it was shown: WTSSendMessageW accepted it for the active console session.
type NoticeReason string

const (
	NoticeShown      NoticeReason = ""
	NoticeNoSession  NoticeReason = "no_session"  // no one is signed in at the console
	NoticeLocked     NoticeReason = "locked"      // the screen is locked
	NoticeFailed     NoticeReason = "failed"      // the OS refused the message
	NoticeTimedOut   NoticeReason = "timeout"     // no answer from the OS within NoticeTimeout
	NoticeNoNotifier NoticeReason = "no_notifier" // this OS has no desktop notifier yet
)

// NoticeTimeout bounds how long ShowNotice waits for the OS to take the notice.
const NoticeTimeout = 10 * time.Second

// ShowNotice puts an informational notice on the active console session and
// returns once the OS has accepted it (not once anyone has read or dismissed
// it), or why it did not. It never waits on the person.
func ShowNotice(ctx context.Context, title, message string) NoticeReason {
	return showNoticeWith(ctx, title, message, showNoticePlatform)
}

func showNoticeWith(ctx context.Context, title, message string, show func(title, message string) NoticeReason) NoticeReason {
	ctx, cancel := context.WithTimeout(ctx, NoticeTimeout)
	defer cancel()
	return ShowNoticeWith(ctx, func(string, string) NoticeReason { return show(title, message) })
}

// ShowNoticeWith runs show and returns NoticeTimedOut if ctx ends first. Only
// for tests and ShowNotice.
func ShowNoticeWith(ctx context.Context, show func(title, message string) NoticeReason) NoticeReason {
	done := make(chan NoticeReason, 1)
	go func() { done <- show("", "") }()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
		return NoticeTimedOut
	}
}
