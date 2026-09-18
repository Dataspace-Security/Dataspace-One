package collectors

import "testing"

// Reading a USB device's identity.
//
// The identity is what a policy allow-list is built on, so the failures that
// matter are not "it did not parse" but the two that let the wrong device
// through: inventing an identity for a device that has none, and producing one
// that does not match what an administrator typed into the policy.

func TestARealDeviceInstanceIDYieldsVendorProductAndSerial(t *testing.T) {
	got := ParseDeviceInstanceID(`USB\VID_0781&PID_5583\4C530001120207115172`)

	if got.VID != "0781" {
		t.Errorf("vid %q, want 0781", got.VID)
	}
	if got.PID != "5583" {
		t.Errorf("pid %q, want 5583", got.PID)
	}
	if got.Serial != "4C530001120207115172" {
		t.Errorf("serial %q", got.Serial)
	}
}

// Windows writes these uppercase; every datasheet and every USB id database
// writes them lowercase. The field is normalised where it enters the system so
// that every reader sees one spelling.
//
// Written with hex letters on purpose. The first version of this test used
// VID_0781, which contains no letters, so lowercasing it is a no-op and the test
// passed with the normalisation deleted -- mutation testing found exactly that.
//
// Worth being straight about what this buys: policy matching does not depend on
// it, because the evaluator compares with containsFold. What depends on it is
// every other reader -- an event store, an export, a console column, a future
// exact comparison -- none of which should have to know that Windows shouts.
func TestVendorAndProductAreNormalisedToLowercase(t *testing.T) {
	got := ParseDeviceInstanceID(`USB\VID_0ABC&PID_DEF0\ABC123`)
	if got.VID != "0abc" {
		t.Errorf("vid %q, want 0abc", got.VID)
	}
	if got.PID != "def0" {
		t.Errorf("pid %q, want def0", got.PID)
	}

	// And an already-lowercase id is unchanged rather than mangled.
	lower := ParseDeviceInstanceID(`USB\vid_0abc&pid_def0\ABC123`)
	if lower.VID != "0abc" || lower.PID != "def0" {
		t.Fatalf("lowercase input: vid %q pid %q", lower.VID, lower.PID)
	}
}

// The serial is case-preserved, unlike the hex fields. It is an opaque string
// the device chose, and lowercasing it would stop it matching what an
// administrator read off the stick or out of Device Manager.
func TestTheSerialIsNotCaseFolded(t *testing.T) {
	got := ParseDeviceInstanceID(`USB\VID_0781&PID_5583\4C530001AbCd`)
	if got.Serial != "4C530001AbCd" {
		t.Fatalf("serial %q was altered", got.Serial)
	}
}

// The important refusal. The USB specification makes the serial string
// descriptor optional and cheap controllers omit it; Windows then synthesises an
// instance id containing "&", derived from the port rather than the device.
//
// Treating that as a serial builds an allow-list on a socket: any stick in that
// port is admitted, and the approved stick is refused in every other port. That
// is worse than no allow-list, because it looks like one.
func TestAPortDerivedInstanceIDIsNotTreatedAsASerial(t *testing.T) {
	for name, id := range map[string]string{
		"no serial descriptor": `USB\VID_0781&PID_5583\7&1e8f2c1b&0&2`,
		"composite suffix":     `USB\VID_0781&PID_5583\4C530001&0`,
	} {
		got := ParseDeviceInstanceID(id)
		if got.Serial != "" {
			t.Errorf("%s: produced serial %q from a port-derived id", name, got.Serial)
		}
		// The vendor and product are still real and still usable: "block all
		// devices from this vendor" works on a stick with no serial.
		if got.VID != "0781" || got.PID != "5583" {
			t.Errorf("%s: lost the vendor or product (%q, %q)", name, got.VID, got.PID)
		}
	}
}

// A half-identity is worse than none. A serial with no vendor would satisfy a
// serial allow-list while leaving the console unable to say what the device is,
// so it is discarded entirely.
func TestAnIdentityWithNoVendorIsDiscarded(t *testing.T) {
	got := ParseDeviceInstanceID(`SCSI\Disk&Ven_Generic\4C530001`)
	if got != (USBIdentity{}) {
		t.Fatalf("a non-USB device produced an identity: %+v", got)
	}
}

func TestMalformedIdsYieldNothingRatherThanGuesses(t *testing.T) {
	for name, id := range map[string]string{
		"empty":            "",
		"enumerator only":  `USB`,
		"no fields":        `USB\\`,
		"vid too short":    `USB\VID_078&PID_5583\ABC`,
		"vid too long":     `USB\VID_07812&PID_5583\ABC`,
		"vid not hex":      `USB\VID_07G1&PID_5583\ABC`,
		"no underscore":    `USB\VID0781&PID5583\ABC`,
		"unrelated device": `PCI\VEN_8086&DEV_1234\3&11583659&0&FC`,
	} {
		if got := ParseDeviceInstanceID(id); got.VID != "" {
			t.Errorf("%s: produced vid %q from %q", name, got.VID, id)
		}
	}
}

// A device with a vendor and no product is still worth reporting: "block this
// vendor" is a policy somebody writes, and refusing the whole identity because
// one field is missing would silently drop it.
func TestAVendorWithoutAProductIsStillAnIdentity(t *testing.T) {
	got := ParseDeviceInstanceID(`USB\VID_0781\4C530001`)
	if got.VID != "0781" {
		t.Fatalf("vid %q", got.VID)
	}
	if got.PID != "" {
		t.Fatalf("invented a product id: %q", got.PID)
	}
	if got.Serial != "4C530001" {
		t.Fatalf("serial %q", got.Serial)
	}
}
