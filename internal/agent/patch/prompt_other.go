//go:build !windows

package agent

import (
	"context"
	"errors"
	"os/exec"
	"runtime"

	"github.com/dataspace-security/dssone/internal/desktop"
)

// NewPrompter returns the platform's Prompter. On macOS and Linux it asks
// through the signed-in person's session (prompt_session.go): osascript on
// a Mac; zenity, kdialog or notify-send on Linux. Elsewhere it reports
// ErrPromptUnsupported, which the manager treats as NoAnswer.
func NewPrompter() Prompter {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return unsupportedPrompter{}
	}
	return systemSessionPrompter()
}

func systemSessionPrompter() SessionPrompter {
	return SessionPrompter{
		GOOS:     runtime.GOOS,
		Sessions: desktopUsers,
		Run:      runInSession,
		Has:      func(name string) bool { _, err := findSystemTool(name); return err == nil },
	}
}

type unsupportedPrompter struct{}

func (unsupportedPrompter) Ask(context.Context, Prompt) (Choice, error) {
	return NoAnswer, ErrPromptUnsupported
}

func desktopUsers() []SessionUser {
	var out []SessionUser
	for _, s := range desktop.Sessions() {
		out = append(out, SessionUser{User: s.User, UID: s.UID})
	}
	return out
}

// runInSession runs argv as the person in their session. A bare program
// name is looked up in the system directories only.
func runInSession(ctx context.Context, u SessionUser, argv ...string) (string, int, error) {
	if len(argv) == 0 {
		return "", -1, errors.New("nothing to run")
	}
	if argv[0][0] != '/' {
		p, err := findSystemTool(argv[0])
		if err != nil {
			return "", -1, err
		}
		argv[0] = p
	}
	for _, s := range desktop.Sessions() {
		if s.UID != u.UID {
			continue
		}
		out, err := s.Command(ctx, argv...).Output()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode(), nil
		}
		if err != nil {
			return "", -1, err
		}
		return string(out), 0, nil
	}
	return "", -1, errNoSession
}

// showNoticePlatform shows the notice in the person's session.
func showNoticePlatform(title, message string) NoticeReason {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return NoticeNoNotifier
	}
	return systemSessionPrompter().Notice(context.Background(), title, message)
}
