//go:build !linux && !windows

package remotehelper

import "runtime"

// Open reports that this platform has no remote connect support yet. macOS
// needs ScreenCaptureKit and a native banner, which need native code; the
// agent refuses sessions on a helper that reports no UI.
func Open() Platform {
	return Platform{Name: runtime.GOOS, Why: "remote connect is not supported on " + runtime.GOOS + " yet"}
}
