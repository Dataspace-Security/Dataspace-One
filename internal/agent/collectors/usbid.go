package collectors

import (
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Reading a USB device's identity out of a Windows device instance id.
//
// # Why this is its own file, and not in the Windows collector
//
// Everything here is string handling, and keeping it out of the syscall file
// means it can be tested on any machine. The Windows collectors in this package
// compile and vet for windows/amd64 on every `make lint` and have never been
// executed on Windows (docs/AGENT.md), so the parts that can be genuinely tested
// somewhere are worth separating from the parts that cannot.
//
// # What the identity is for
//
// policy.DestinationSel has carried `usb_vids`, `usb_pids` and `serials` since
// the policy model was written, and the evaluator has always matched on them.
// The agent had nowhere to put a vendor or product id -- collector.Destination
// had no such field -- so a policy saying "only these approved devices" compiled,
// signed, distributed to the fleet, and could never fire. Nothing said so.
//
// # Vendor and product, versus serial
//
// They answer different questions and a bank asks both. VID and PID identify the
// *model*: "only IronKey devices", which is a purchasing decision and survives a
// user reformatting the stick. The serial identifies *one device*: "this
// particular stick, issued to this person".
//
// The serial here is the one in the device instance id, which is the hardware
// serial the device reports over USB. That is a stronger identifier than the
// volume serial the collector previously used on its own: a volume serial is set
// at format time, so anybody who can reformat a stick can change it, and an
// allow-list built on it is one right-click from being defeated.
//
// Not every device has one. The USB specification makes the serial string
// descriptor optional, and cheap flash controllers routinely omit it -- Windows
// then synthesises an instance id whose third segment starts with "&", which is
// a per-port value rather than a per-device one. Treating that as a serial would
// allow-list a *port*, so it is discarded and the caller falls back.

// USBIdentity is what a device instance id yields.
type USBIdentity struct {
	// VID and PID are four lowercase hex digits, without the "0x".
	VID string
	PID string
	// Serial is the hardware serial, empty when the device does not report one.
	Serial string
}

// ParseDeviceInstanceID reads a Windows device instance id.
//
// The shape is `USB\VID_0781&PID_5583\4C530001120207115172`: an enumerator, a
// hardware id, and an instance id. Anything that does not look like that yields
// a zero identity rather than an error -- the caller is a collector on a hot
// path with no way to act on one, and a device it cannot identify is a device it
// reports without an identity, which is exactly what the policy layer expects to
// see for a device that has none.
func ParseDeviceInstanceID(id string) USBIdentity {
	parts := strings.Split(id, `\`)
	if len(parts) < 2 {
		return USBIdentity{}
	}

	var out USBIdentity
	for _, field := range strings.Split(parts[1], "&") {
		key, value, ok := strings.Cut(field, "_")
		if !ok {
			continue
		}
		switch strings.ToUpper(key) {
		case "VID":
			out.VID = normaliseHex(value)
		case "PID":
			out.PID = normaliseHex(value)
		}
	}
	// A device with no vendor is not a USB device as far as this is concerned,
	// and returning a serial without one would produce a half-identity that
	// matches a serial allow-list while telling nobody what the device is.
	if out.VID == "" {
		return USBIdentity{}
	}

	if len(parts) > 2 {
		out.Serial = deviceSerial(parts[2])
	}
	return out
}

// deviceSerial keeps the instance id only when it is a real serial.
//
// Windows puts a "&" in the instance id of a device that reported no serial
// string -- the value is then derived from the port the device is plugged into,
// so it identifies a socket on a particular machine rather than a stick. An
// allow-list built on one of those admits any device in that port and refuses
// the approved stick in every other port, which is worse than having no
// allow-list at all.
func deviceSerial(instance string) string {
	// The instance id may carry a trailing "&0" interface suffix on a composite
	// device; the ampersand test below covers that too.
	if instance == "" || strings.Contains(instance, "&") {
		return ""
	}
	return instance
}

// normaliseHex lowercases a four-digit hex field, or returns empty.
//
// Delegated to the protocol package because the same rule runs again at ingest,
// on a value the server has no reason to trust. Keeping one implementation is
// what stops the two ends from disagreeing about what a vendor id is.
//
// Policy matching on the endpoint does not depend on it -- the evaluator
// compares with containsFold, and mutation testing confirmed a match still
// happens with this removed. What depends on it is every other reader: the event
// store, the SIEM feed, a console column, any later exact comparison.
func normaliseHex(s string) string {
	return protocol.NormaliseUSBID(s)
}
