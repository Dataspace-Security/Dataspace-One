package patch

// Target states shared by the dispatcher, the agent report path and the
// console. A patch_targets row moves forward through them; the only way back is
// the retry bump (failed -> assigned), which is explicit and audited.
const (
	// StatePending: the target exists but nothing has been sent to the device.
	StatePending = "pending"
	// StateAssigned: the device has been told (command queued).
	StateAssigned = "assigned"
	// StateDownloading: the device is fetching the package.
	StateDownloading = "downloading"
	// StateStaged: the package is on the device, hash-verified, waiting for the
	// user (or the window) to install. "downloaded" is the legacy spelling.
	StateStaged = "staged"
	// StateInstalling: the install is running.
	StateInstalling = "installing"
	// StateInstalled: the device reports the install finished.
	StateInstalled = "installed"
	// StateFailed: terminal for this attempt; retry re-assigns.
	StateFailed = "failed"
	// StateDeferred: the user postponed an install of a staged package.
	StateDeferred = "deferred"
)

// Legacy and server-computed target states already in use by the control plane.
const (
	StateNotApplicable    = "not_applicable"
	StateException        = "exception"
	StateVerified         = "verified"
	StateLostAfterInstall = "lost_after_install"
	StateDrifted          = "drifted"
	StatePendingReboot    = "pending_reboot"
	// StateDownloaded is the legacy alias of StateStaged; it is accepted on read
	// and normalised by canonicalState.
	StateDownloaded = "downloaded"
)

// canonicalState folds the legacy "downloaded" spelling into StateStaged.
func canonicalState(s string) string {
	if s == StateDownloaded {
		return StateStaged
	}
	return s
}

// transitions is the forward-only table. A state absent as a key is terminal.
var transitions = map[string][]string{
	StatePending:     {StateAssigned, StateNotApplicable, StateException},
	StateAssigned:    {StateDownloading, StateFailed},
	StateDownloading: {StateStaged, StateFailed},
	StateStaged:      {StateInstalling, StateDeferred, StateFailed},
	StateDeferred:    {StateStaged},
	// P10: the installer may say the package does not apply, or (wusa
	// 0x80070BC9) that an earlier change's restart must happen first.
	StateInstalling:    {StateInstalled, StateFailed, StatePendingReboot, StateNotApplicable, StateDeferred},
	StatePendingReboot: {StateInstalled, StateFailed},
	StateInstalled:     {StateVerified, StateLostAfterInstall},
	StateVerified:      {StateDrifted},
	StateDrifted:       {StateVerified},
	StateFailed:        {StateAssigned}, // retry bump only
	// A check-in is the only way back. recoverLostAfterInstall does it; a
	// device cannot report this state, and it cannot report its way out of it
	// except by the server noticing the device is here again.
	StateLostAfterInstall: {StateInstalled},
}

// allowedTransition reports whether a target may move from one state to
// another. Staying in the same state is not a transition. Cancellation by a
// deployment (revoke, cancel) is handled on the deployment and never goes
// through this table.
func allowedTransition(from, to string) bool {
	from, to = canonicalState(from), canonicalState(to)
	if from == to {
		return false
	}
	for _, next := range transitions[from] {
		if next == to {
			return true
		}
	}
	return false
}
