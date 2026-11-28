//go:build !windows

package agent

import "context"

// NewPrompter returns the platform's Prompter. On macOS and Linux there is no
// local prompt yet: Ask always reports ErrPromptUnsupported, which the manager
// treats as NoAnswer. The admin install trigger and the deadline auto-install
// work on these platforms exactly as on Windows; only the "install now / later"
// dialog is missing.
func NewPrompter() Prompter { return unsupportedPrompter{} }

type unsupportedPrompter struct{}

func (unsupportedPrompter) Ask(context.Context, Prompt) (Choice, error) {
	return NoAnswer, ErrPromptUnsupported
}

// showNoticePlatform: no desktop notifier off Windows.
func showNoticePlatform(string, string) NoticeReason { return NoticeNoNotifier }
