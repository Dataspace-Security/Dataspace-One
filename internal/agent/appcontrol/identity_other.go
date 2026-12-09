//go:build !linux && !darwin && !windows

package appcontrol

// lookupIdentity knows nothing on other platforms.
func lookupIdentity(string) Identity { return Identity{} }
