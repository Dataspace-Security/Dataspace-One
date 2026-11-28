//go:build !windows

package service

// Off Windows there is no service descriptor to harden; see harden.go for what
// systemd and launchd do instead, and why the agent does not write a drop-in.

func harden(bool) error { return ErrHardeningUnsupported }

func hardened() (bool, error) { return false, ErrHardeningUnsupported }

// requestRelease has nothing to lift. The uninstall command has already
// checked the code by the time it gets here.
func requestRelease(string, string) error { return nil }

// releaseByAgent cannot succeed here: there is no channel to the running
// agent to check a code with, and so no way to tell the right code from any
// other once the settings on disk no longer verify.
func releaseByAgent(string, string) error { return ErrHardeningUnsupported }
