//go:build windows

package main

import (
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// enrolledKey is where an enrolled machine records its device id. The MSI's
// launch condition reads it (RegistrySearch, AGENT_ENROLLED) to let a
// reinstall or repair through without an enrolment code: wixl cannot build
// the DirectorySearch for identity.json that was there before.
const enrolledKey = `SOFTWARE\Dataspace\DLP`

// markEnrolled records the device id in HKLM. Best effort: without it a
// reinstall of the same version asks for a code, nothing worse.
func markEnrolled(deviceID string, log *slog.Logger) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, enrolledKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		log.Warn("could not record enrolment in the registry", "err", err)
		return
	}
	defer k.Close()
	if err := k.SetStringValue("DeviceID", deviceID); err != nil {
		log.Warn("could not record enrolment in the registry", "err", err)
	}
}

// clearEnrolled removes the record on uninstall (not on upgrade).
func clearEnrolled() {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, enrolledKey, registry.SET_VALUE|registry.WOW64_64KEY); err == nil {
		_ = k.DeleteValue("DeviceID")
		k.Close()
	}
}

// sessionRunKey and sessionRunValue start dssone-session for every person at
// sign-in. The MSI writes the same value; this is for the one-line
// installer, which puts dssone-session.exe beside the agent.
const (
	sessionRunKey   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	sessionRunValue = "DataspaceOneSession"
)

// registerSessionHelper starts dssone-session at sign-in when it is beside
// the agent. Without it a service agent has no clipboard protection: the
// service cannot see a person's clipboard.
func registerSessionHelper(exe string, log *slog.Logger) {
	helper := filepath.Join(filepath.Dir(exe), "dssone-session.exe")
	if _, err := os.Stat(helper); err != nil {
		log.Warn("dssone-session.exe is not beside the agent; the clipboard is not protected on this machine")
		return
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, sessionRunKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		log.Warn("could not start dssone-session at sign-in", "err", err)
		return
	}
	defer k.Close()
	if err := k.SetStringValue(sessionRunValue, `"`+helper+`"`); err != nil {
		log.Warn("could not start dssone-session at sign-in", "err", err)
	}
}

// unregisterSessionHelper stops starting it (uninstall, not upgrade).
func unregisterSessionHelper() {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, sessionRunKey, registry.SET_VALUE|registry.WOW64_64KEY); err == nil {
		_ = k.DeleteValue(sessionRunValue)
		k.Close()
	}
}
