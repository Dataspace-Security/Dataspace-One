package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// The macOS and Linux prompt (PRD 43): asked through the signed-in person's
// own session, since the agent runs as root with no display of its own.
//
//   - macOS: osascript's `display dialog` in the console user's GUI session
//     (launchctl asuser), with "Later" and "Restart now" (or "Install now")
//     buttons and "giving up after" as the countdown: no answer in time is
//     no answer, never consent.
//   - Linux: zenity, else kdialog, in the person's X11 or Wayland session
//     (runuser with the session's DISPLAY, WAYLAND_DISPLAY and D-Bus
//     address). Where neither is installed, notify-send shows the message
//     as a notification and the answer is no answer; with none of the three
//     the prompt is logged and the restart deferred, as on a server with no
//     desktop at all.
//
// The same rules as Windows hold: a deferral is the user's "Later", any
// failure or timeout is NoAnswer, and the manager's limits force the
// restart once deferrals run out.

// SessionUser is one signed-in person, as the platform's session list gives
// it.
type SessionUser struct {
	User string
	UID  int
}

// SessionRunner runs argv as the person, in their session, and returns its
// output and exit code (exit code -1 with an error when it could not run).
type SessionRunner func(ctx context.Context, u SessionUser, argv ...string) (out string, code int, err error)

// SessionPrompter asks through the session helper programs.
type SessionPrompter struct {
	GOOS     string
	Sessions func() []SessionUser
	Run      SessionRunner
	// Has reports whether a helper program is installed.
	Has     func(name string) bool
	Log     *slog.Logger
	Timeout time.Duration
}

func (p SessionPrompter) timeout() time.Duration {
	if p.Timeout > 0 {
		return p.Timeout
	}
	return 10 * time.Minute
}

func (p SessionPrompter) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

// appleString quotes s for an AppleScript string literal.
func appleString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// yesLabel is the button that means "now".
func yesLabel(pr Prompt) string {
	if strings.Contains(strings.ToLower(pr.Title), "restart") {
		return "Restart now"
	}
	return "Install now"
}

// osascriptDialog is the AppleScript for a prompt.
func osascriptDialog(pr Prompt, giveUp time.Duration) string {
	buttons := `{"OK"}`
	def := `"OK"`
	if pr.CanDefer {
		buttons = `{"Later", ` + appleString(yesLabel(pr)) + `}`
		def = `"Later"`
	}
	return "display dialog " + appleString(pr.Message) + " with title " + appleString(pr.Title) +
		" buttons " + buttons + " default button " + def + " with icon caution giving up after " +
		strconv.Itoa(int(giveUp.Seconds()))
}

// parseOsascript reads `button returned:X, gave up:Y`.
func parseOsascript(out string, pr Prompt) Choice {
	if !pr.CanDefer || strings.Contains(out, "gave up:true") {
		return NoAnswer
	}
	switch {
	case strings.Contains(out, "button returned:"+yesLabel(pr)):
		return InstallNow
	case strings.Contains(out, "button returned:Later"):
		return Defer
	}
	return NoAnswer
}

// Ask shows the prompt to the first signed-in person.
func (p SessionPrompter) Ask(ctx context.Context, pr Prompt) (Choice, error) {
	if p.Sessions == nil || p.Run == nil {
		return NoAnswer, ErrPromptUnsupported
	}
	users := p.Sessions()
	if len(users) == 0 {
		return NoAnswer, nil // nobody at the screen: ask again later
	}
	u := users[0]
	ctx, cancel := context.WithTimeout(ctx, p.timeout()+30*time.Second)
	defer cancel()
	switch p.GOOS {
	case "darwin":
		out, code, err := p.Run(ctx, u, "/usr/bin/osascript", "-e", osascriptDialog(pr, p.timeout()))
		if err != nil || code != 0 {
			// Exit 1 with "User canceled" is not possible with these
			// buttons; anything else is no answer.
			return NoAnswer, err
		}
		return parseOsascript(out, pr), nil
	case "linux":
		return p.askLinux(ctx, u, pr)
	}
	return NoAnswer, ErrPromptUnsupported
}

func (p SessionPrompter) has(name string) bool { return p.Has != nil && p.Has(name) }

func (p SessionPrompter) askLinux(ctx context.Context, u SessionUser, pr Prompt) (Choice, error) {
	secs := strconv.Itoa(int(p.timeout().Seconds()))
	switch {
	case p.has("zenity"):
		args := []string{"zenity", "--title=" + pr.Title, "--text=" + pr.Message, "--timeout=" + secs, "--no-markup"}
		if pr.CanDefer {
			args = append(args, "--question", "--ok-label="+yesLabel(pr), "--cancel-label=Later")
		} else {
			args = append(args, "--info")
		}
		_, code, err := p.Run(ctx, u, args...)
		if err != nil {
			return NoAnswer, err
		}
		switch {
		case !pr.CanDefer:
			return NoAnswer, nil
		case code == 0:
			return InstallNow, nil
		case code == 1:
			return Defer, nil
		}
		return NoAnswer, nil // 5: timed out
	case p.has("kdialog"):
		args := []string{"kdialog", "--title", pr.Title}
		if pr.CanDefer {
			args = append(args, "--yesno", pr.Message, "--yes-label", yesLabel(pr), "--no-label", "Later")
		} else {
			args = append(args, "--msgbox", pr.Message)
		}
		_, code, err := p.Run(ctx, u, args...)
		if err != nil || !pr.CanDefer {
			return NoAnswer, err
		}
		switch code {
		case 0:
			return InstallNow, nil
		case 1:
			return Defer, nil
		}
		return NoAnswer, nil
	case p.has("notify-send"):
		_, _, err := p.Run(ctx, u, "notify-send", "--urgency=critical", "--app-name=DSS ONE", pr.Title, pr.Message)
		return NoAnswer, err
	}
	p.log().Info("no desktop prompt program on this machine; the question is logged and the restart deferred",
		"title", pr.Title, "message", pr.Message)
	return NoAnswer, nil
}

// Notice shows an informational notice (the countdown before a forced
// restart) in the person's session.
func (p SessionPrompter) Notice(ctx context.Context, title, message string) NoticeReason {
	if p.Sessions == nil || p.Run == nil {
		return NoticeNoNotifier
	}
	users := p.Sessions()
	if len(users) == 0 {
		return NoticeNoSession
	}
	u := users[0]
	var argv []string
	switch {
	case p.GOOS == "darwin":
		argv = []string{"/usr/bin/osascript", "-e", "display notification " + appleString(message) + " with title " + appleString(title)}
	case p.has("notify-send"):
		argv = []string{"notify-send", "--urgency=critical", "--app-name=DSS ONE", title, message}
	default:
		p.log().Info("no desktop notifier; notice logged", "title", title, "message", message)
		return NoticeNoNotifier
	}
	if _, code, err := p.Run(ctx, u, argv...); err != nil || code != 0 {
		return NoticeFailed
	}
	return NoticeShown
}

// errNoSession is returned by a runner when the session ended.
var errNoSession = errors.New("the session has ended")

var _ = errNoSession

// countdownMessage is the notice before a forced restart.
func countdownMessage(after time.Duration, reason string) string {
	return fmt.Sprintf("This computer will restart in %s to finish installing updates. Save your work. (%s)",
		after.Round(time.Minute), reason)
}
