//go:build windows

package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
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
	//
	// PRD 32: a VM cloned from an image that was not sysprepped keeps the
	// template's MachineGuid, and the server would merge the clones into one
	// device. The SMBIOS system UUID, which the hypervisor sets per VM,
	// tells them apart. Without one (or with a placeholder) the id is the
	// MachineGuid alone, as before.
	guid = strings.ToLower(strings.TrimSpace(guid))
	if hw := normalHardwareUUID(windowsSystemUUID()); hw != "" {
		sum := sha256.Sum256([]byte("dataspace-dlp:machine:" + guid + "|" + hw))
		return hex.EncodeToString(sum[:]), nil
	}
	sum := sha256.Sum256([]byte("dataspace-dlp:" + guid))
	return hex.EncodeToString(sum[:]), nil
}

// LegacyMachineIDs are the ids earlier agents computed on this machine: the
// MachineGuid alone, and the hostname fallback. An identity enrolled under
// one is this machine's, not a copy.
func LegacyMachineIDs() []string {
	var out []string
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		if guid, _, err := key.GetStringValue("MachineGuid"); err == nil && strings.TrimSpace(guid) != "" {
			sum := sha256.Sum256([]byte("dataspace-dlp:" + strings.ToLower(strings.TrimSpace(guid))))
			out = append(out, hex.EncodeToString(sum[:]))
		}
		key.Close()
	}
	if id, err := fallbackMachineID(); err == nil {
		out = append(out, id)
	}
	return out
}

var procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")

// windowsSystemUUID reads the raw SMBIOS table ('RSMB') and returns the
// system UUID; empty when it cannot be read.
func windowsSystemUUID() string {
	const rsmb = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
	if procGetSystemFirmwareTable.Find() != nil {
		return ""
	}
	n, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, 0, 0)
	if n == 0 || n > 1<<20 {
		return ""
	}
	buf := make([]byte, n)
	got, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n)
	if got == 0 || got > n {
		return ""
	}
	return smbiosSystemUUID(buf[:got])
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
