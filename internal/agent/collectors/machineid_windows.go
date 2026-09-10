//go:build windows

package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// MachineID returns a stable, hardware-derived identifier for this endpoint.
//
// Stability is the requirement that matters: a reinstalled agent must present
// the same id so the control plane re-binds it to its existing device record
// instead of consuming another licence seat and splitting the machine's
// history. MachineGuid survives an agent reinstall and a user profile reset; it
// does not survive re-imaging the OS, which is correct -- that genuinely is a
// different install.
func MachineID() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return fallbackMachineID()
	}
	defer key.Close()

	guid, _, err := key.GetStringValue("MachineGuid")
	if err != nil || strings.TrimSpace(guid) == "" {
		return fallbackMachineID()
	}

	// Hashed rather than sent raw: MachineGuid is a system identifier used by
	// other software for licensing, and there is no reason for our control
	// plane to hold the original.
	sum := sha256.Sum256([]byte("dataspace-dlp:" + strings.ToLower(strings.TrimSpace(guid))))
	return hex.EncodeToString(sum[:]), nil
}

// fallbackMachineID is used when the registry is unreadable, which happens on
// hardened builds and in some container images. Weaker -- a rename produces a
// new identity -- so it is a last resort rather than the default.
func fallbackMachineID() (string, error) {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "", errors.New("collectors: cannot determine a stable machine id")
	}
	sum := sha256.Sum256([]byte("dataspace-dlp:hostname:" + strings.ToLower(host)))
	return hex.EncodeToString(sum[:]), nil
}
