package collectors

import (
	"os"
	"path/filepath"
	"strings"
)

// What Linux sysfs says about the block device behind a mount: is it
// removable, which USB device is it, and is it encrypted.
//
// No build tag. Everything here is path walking and file reading under a
// sysfs root the caller passes, so the tests build a fake /sys in a temporary
// directory -- symlinks and all, the way the kernel lays it out -- and run on
// any machine. The Linux enforcer (internal/agent/verdict) passes "/sys".
//
// # The layout this reads
//
//	/sys/class/block/sdb1 -> ../../devices/pci0000:00/0000:00:14.0/usb2/2-1/
//	                         2-1:1.0/host3/target3:0:0/3:0:0:0/block/sdb/sdb1
//	.../usb2/2-1/idVendor, idProduct, serial   the USB device
//	.../block/sdb/removable                    the disk's removable flag
//
// and for a LUKS volume opened by udisks or cryptsetup:
//
//	/dev/mapper/luks-<uuid> -> ../dm-0
//	/sys/class/block/dm-0 -> ../../devices/virtual/block/dm-0
//	.../dm-0/dm/uuid        "CRYPT-LUKS2-<uuid>-luks-<uuid>"
//	.../dm-0/slaves/sdb1 -> ../../../../pci0000:00/.../block/sdb/sdb1
//
// A device-mapper device names the devices it sits on in slaves/, so the
// walk follows them down to the physical stick: that is where the removable
// flag and the USB identity live, and the encryption is the dm layer above
// it. LVM on LUKS is the same walk one level deeper.
//
// # What "encrypted" means here
//
// True when a dm-crypt layer (a dm uuid beginning "CRYPT-") is anywhere in
// the chain between the mount and the stick. False when the chain was read
// to the bottom and has none. Unknown (nil) when sysfs could not be read.
//
// A hardware-encrypted stick (an IronKey, an Apricorn) presents itself as a
// plain block device once unlocked; nothing in sysfs says it is encrypted,
// so it reads as false. A rule that should admit those names them by vendor
// and product id instead.

// BlockDevice is what ProbeBlockDevice found.
type BlockDevice struct {
	// Removable is the kernel's removable flag on the disk, or the device
	// sitting on the USB bus.
	Removable bool
	// USB is the vendor, product and serial of the USB device, when the
	// disk is on one.
	USB USBIdentity
	// Encrypted: see the package comment above.
	Encrypted *bool
}

// maxSlaveDepth bounds the device-mapper walk. Real stacks are two deep
// (LVM on LUKS); a loop in a corrupted sysfs must not hang an open().
const maxSlaveDepth = 4

// ProbeBlockDevice reads sysfs under sysRoot for the device a mount's source
// names (/dev/sdb1, /dev/mapper/luks-..., /dev/dm-0). Best effort: anything
// it cannot read leaves the corresponding field at its zero value.
func ProbeBlockDevice(sysRoot, source string) BlockDevice {
	// ToSlash: a no-op on Linux, where this runs; the tests also run on
	// Windows, where the fake tree's paths use backslashes.
	if !strings.Contains(filepath.ToSlash(source), "/dev/") {
		return BlockDevice{}
	}
	resolved := source
	if r, err := filepath.EvalSymlinks(source); err == nil {
		resolved = r
	}
	name := filepath.Base(resolved)
	if name == "" || name == "." || name == "/" {
		return BlockDevice{}
	}
	// The directories below are compared against sysRoot after symlinks are
	// resolved, so sysRoot is resolved too.
	if r, err := filepath.EvalSymlinks(sysRoot); err == nil {
		sysRoot = r
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "block", name))
	if err != nil {
		return BlockDevice{}
	}

	var (
		out     BlockDevice
		crypt   bool
		reached bool
	)
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxSlaveDepth {
			return
		}
		if uuid, err := os.ReadFile(filepath.Join(dir, "dm", "uuid")); err == nil {
			if strings.HasPrefix(strings.TrimSpace(string(uuid)), "CRYPT-") {
				crypt = true
			}
			slaves, err := os.ReadDir(filepath.Join(dir, "slaves"))
			if err != nil {
				return
			}
			for _, s := range slaves {
				next, err := filepath.EvalSymlinks(filepath.Join(dir, "slaves", s.Name()))
				if err == nil {
					walk(next, depth+1)
				}
			}
			return
		}
		// A physical disk or partition: the bottom of the stack.
		reached = true
		if removableFlag(dir) || removableFlag(filepath.Dir(dir)) ||
			strings.Contains(filepath.ToSlash(strings.TrimPrefix(dir, sysRoot)), "/usb") {
			out.Removable = true
		}
		if out.USB.VID == "" {
			out.USB = usbIdentityAbove(sysRoot, dir)
		}
	}
	walk(dir, 0)

	if reached {
		out.Encrypted = &crypt
	}
	return out
}

func removableFlag(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "removable"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// usbIdentityAbove walks up from a block device's sysfs directory to the
// USB device it hangs off -- the first ancestor carrying idVendor -- and
// reads its ids and serial. Zero when the disk is not on USB.
func usbIdentityAbove(sysRoot, dir string) USBIdentity {
	root := filepath.Clean(sysRoot)
	for d := dir; len(d) > len(root) && strings.HasPrefix(d, root); d = filepath.Dir(d) {
		vid, err := os.ReadFile(filepath.Join(d, "idVendor"))
		if err != nil {
			continue
		}
		out := USBIdentity{VID: normaliseHex(strings.TrimSpace(string(vid)))}
		if out.VID == "" {
			return USBIdentity{}
		}
		if pid, err := os.ReadFile(filepath.Join(d, "idProduct")); err == nil {
			out.PID = normaliseHex(strings.TrimSpace(string(pid)))
		}
		if serial, err := os.ReadFile(filepath.Join(d, "serial")); err == nil {
			out.Serial = sysfsSerial(string(serial))
		}
		return out
	}
	return USBIdentity{}
}

// sysfsSerial keeps the USB serial string descriptor when it is usable as an
// identifier: trimmed, printable, not absurdly long. Some controllers report
// a serial of spaces or zeros; an empty or all-zero serial is no serial,
// for the same reason deviceSerial discards a port-derived one on Windows:
// an allow-list built on it would admit every stick of that model.
func sysfsSerial(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 || strings.Trim(s, "0") == "" {
		return ""
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return ""
		}
	}
	return s
}
