//go:build windows

package agent

// Windows installs native Windows Update packages through the Windows
// Update Agent (native.go), with the update id passed in the environment.
const nativeWindowsUpdate = true

var nativePowerShell = powershellEnv
