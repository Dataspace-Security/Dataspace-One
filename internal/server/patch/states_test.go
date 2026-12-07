package patch

import "testing"

// Pure table test: no database needed.
func TestAllowedTransition(t *testing.T) {
	cases := []struct {
		from, to string
		want     bool
	}{
		{StatePending, StateAssigned, true},
		{StateAssigned, StateDownloading, true},
		{StateDownloading, StateStaged, true},
		{StateDownloading, StateFailed, true},
		{StateStaged, StateInstalling, true},
		{StateStaged, StateDeferred, true},
		{StateDeferred, StateStaged, true},
		{StateInstalling, StateInstalled, true},
		{StateInstalling, StateFailed, true},
		{StateInstalling, StatePendingReboot, true},
		{StateInstalling, StateNotApplicable, true}, // P10
		{StateInstalling, StateDeferred, true},      // P10: restart wait
		{StateDownloading, StateNotApplicable, false},
		{StatePendingReboot, StateInstalled, true},
		{StateFailed, StateAssigned, true}, // retry bump
		// Check-in recovery. Verified still has to be earned from inventory.
		{StateLostAfterInstall, StateInstalled, true},
		{StateLostAfterInstall, StateVerified, false},

		// The legacy alias behaves as staged on both sides.
		{StateDownloaded, StateInstalling, true},
		{StateDownloading, StateDownloaded, true},

		// Nothing skips ahead or goes backwards.
		{StatePending, StateInstalling, false},
		{StateAssigned, StateStaged, false},
		{StateStaged, StateDownloading, false},
		{StateInstalled, StateInstalling, false},
		{StateInstalled, StateFailed, false},
		{StateFailed, StateInstalled, false},
		{StateVerified, StateDrifted, true},
		{StateDrifted, StateVerified, true},
		{StateVerified, StateAssigned, false},
		{StateInstalling, StateStaged, false},

		// Same state is not a transition; unknown states go nowhere.
		{StateStaged, StateStaged, false},
		{StateDownloaded, StateStaged, false},
		{"bogus", StateAssigned, false},
		{StatePending, "bogus", false},
	}
	for _, c := range cases {
		if got := allowedTransition(c.from, c.to); got != c.want {
			t.Errorf("allowedTransition(%q, %q) = %v, want %v", c.from, c.to, got, c.want)
		}
	}
}
