//go:build !windows

package agent

// Only Windows has Windows Update.
func nativeWUfBRegistry() wufbRegistry { return nil }
