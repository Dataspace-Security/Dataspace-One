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
