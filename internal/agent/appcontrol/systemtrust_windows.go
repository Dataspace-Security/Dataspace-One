//go:build windows

package appcontrol

// rootOwnedNotShared is not used on Windows (see systemtrust.go).
var rootOwnedNotShared func(string) bool
