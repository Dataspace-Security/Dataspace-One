//go:build !linux

package selfupdate

// readOnlyDir is a Linux concern (a systemd unit's ProtectSystem=strict);
// elsewhere the swap is simply attempted.
func readOnlyDir(string) bool { return false }
