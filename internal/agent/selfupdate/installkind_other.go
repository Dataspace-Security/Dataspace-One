//go:build !windows

package selfupdate

// msiInstalled is Windows only.
func msiInstalled() bool { return false }
