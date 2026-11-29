package devicefacts

import (
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// macEncryption reads `diskutil info -plist /`: FileVault on the system
// volume is "on", a volume diskutil says is not encrypted is "off", and a
// plist it cannot read is unknown. No build tag so it is tested everywhere.
func macEncryption(plist []byte) (state, method string) {
	info := collectors.ParseDiskutilInfo(plist)
	switch {
	case info.Encrypted == nil:
		return "", ""
	case *info.Encrypted:
		return protocol.DiskEncryptionOn, "FileVault"
	}
	return protocol.DiskEncryptionOff, ""
}

// windowsEncryption reads the BitLocker query's output for the system
// drive (collectors.BitLockerQuery). No build tag, for the same reason.
func windowsEncryption(out []byte) (state, method string) {
	enc := collectors.ParseBitLockerCIM(out)
	switch {
	case enc == nil:
		return "", ""
	case *enc:
		return protocol.DiskEncryptionOn, "BitLocker"
	}
	return protocol.DiskEncryptionOff, ""
}
