package agentapi

import (
	"net"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// deviceFactsIn bounds what a heartbeat's facts may store: text is clipped,
// an address that does not parse is dropped, an encryption state outside
// the two values is unknown, and a disk reading that cannot be true (free
// above total) is dropped whole.
func deviceFactsIn(f protocol.DeviceFacts) store.DeviceFactsIn {
	out := store.DeviceFactsIn{
		PrimaryUser: clipString(strings.TrimSpace(strings.ToValidUTF8(f.PrimaryUser, "")), 256),
		CollectedAt: f.CollectedAt.UTC(),
	}
	if ip := net.ParseIP(strings.TrimSpace(f.IPAddress)); ip != nil {
		out.IPAddress = ip.String()
	}
	switch f.DiskEncryption {
	case protocol.DiskEncryptionOn:
		out.DiskEncryption = f.DiskEncryption
		switch f.DiskEncryptionMethod {
		case "BitLocker", "FileVault", "LUKS":
			out.DiskEncryptionMethod = f.DiskEncryptionMethod
		}
	case protocol.DiskEncryptionOff:
		out.DiskEncryption = f.DiskEncryption
	}
	if f.DiskTotalBytes > 0 && f.DiskFreeBytes >= 0 && f.DiskFreeBytes <= f.DiskTotalBytes {
		out.DiskFreeBytes, out.DiskTotalBytes = f.DiskFreeBytes, f.DiskTotalBytes
	}
	if out.CollectedAt.IsZero() || out.CollectedAt.After(time.Now().Add(24*time.Hour)) {
		out.CollectedAt = time.Time{}
	}
	return out
}
