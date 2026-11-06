//go:build windows

package agent

import "testing"

// Compile-and-logic check only: it never shows a dialog. It also pins that the
// Windows prompter satisfies Prompter and that a timeout is never consent.
var _ Prompter = wtsPrompter{}

func TestChoiceFromResponse(t *testing.T) {
	cases := []struct {
		name     string
		resp     uint32
		canDefer bool
		want     Choice
	}{
		{"yes installs", idYes, true, InstallNow},
		{"no defers", idNo, true, Defer},
		{"timeout is no answer", idTimeout, true, NoAnswer},
		{"ok on an informational box is no answer", idOK, false, NoAnswer},
		{"yes on an informational box is no answer", idYes, false, NoAnswer},
		{"unknown code is no answer", 12345, true, NoAnswer},
	}
	for _, c := range cases {
		if got := choiceFromResponse(c.resp, c.canDefer); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
