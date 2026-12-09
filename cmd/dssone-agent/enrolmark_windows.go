//go:build windows

package main

import (
	"log/slog"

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
