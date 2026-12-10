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
//
// legacyEnrolledKey is where agents before the DSS One name recorded it.
// The agent moves the value to enrolledKey at its next start
// (migrateEnrolMark); the MSI still searches the legacy key too, so an
// upgrade of a machine whose old agent never started again is still
// recognised as enrolled.
const (
	enrolledKey       = `SOFTWARE\DSSONE`
	legacyEnrolledKey = `SOFTWARE\Dataspace\DLP`
	legacyVendorKey   = `SOFTWARE\Dataspace`
	deviceIDValue     = "DeviceID"
)

// markEnrolled records the device id in HKLM. Best effort: without it a
// reinstall of the same version asks for a code, nothing worse.
func markEnrolled(deviceID string, log *slog.Logger) {
	if err := writeEnrolMark(deviceID); err != nil {
		log.Warn("could not record enrolment in the registry", "err", err)
	}
}

func writeEnrolMark(deviceID string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, enrolledKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(deviceIDValue, deviceID)
}

// migrateEnrolMark moves the legacy record to enrolledKey and deletes the
// legacy key (and the Dataspace key above it, when that is left empty).
// Silent when there is nothing to move or no right to (a person's status
// check); the service, which has the right, does it on its next start.
func migrateEnrolMark(log *slog.Logger) {
	old, err := registry.OpenKey(registry.LOCAL_MACHINE, legacyEnrolledKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	id, _, err := old.GetStringValue(deviceIDValue)
	old.Close()
	if err == nil && id != "" {
		// Keep a record the new key already holds: it was written by this
		// agent and is the current one.
		if cur, err := registry.OpenKey(registry.LOCAL_MACHINE, enrolledKey, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			if v, _, err := cur.GetStringValue(deviceIDValue); err == nil && v != "" {
				id = ""
			}
			cur.Close()
		}
		if id != "" {
			if err := writeEnrolMark(id); err != nil {
				return // no right to; the legacy record stays for the MSI
			}
		}
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, legacyEnrolledKey); err != nil {
		return
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, legacyVendorKey, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY); err == nil {
		st, serr := k.Stat()
		k.Close()
		if serr == nil && st.SubKeyCount == 0 && st.ValueCount == 0 {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, legacyVendorKey)
		}
	}
	log.Info("moved the enrolment record to its DSS One registry key", "from", `HKLM\`+legacyEnrolledKey, "to", `HKLM\`+enrolledKey)
}

// clearEnrolled removes the record on uninstall (not on upgrade), the legacy
// one too.
func clearEnrolled() {
	for _, key := range []string{enrolledKey, legacyEnrolledKey} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.SET_VALUE|registry.WOW64_64KEY); err == nil {
			_ = k.DeleteValue(deviceIDValue)
			k.Close()
		}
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
