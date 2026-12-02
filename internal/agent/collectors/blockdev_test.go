package collectors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sysRel keeps a sysfs-shaped relative path as a directory name on Windows.
// The real kernel uses colons (pci0000:00, 2-1:1.0); a colon is illegal in a
// Windows directory name, and the walk under test climbs to idVendor rather
// than parsing those segments.
func sysRel(rel string) string {
	return strings.ReplaceAll(rel, ":", "_")
}

// fakeSys lays out a sysfs tree the way the kernel does -- real directories
// under /sys/devices, symlinks from /sys/class/block and from slaves/ -- and a
// /dev beside it, so ProbeBlockDevice walks the same shapes it walks on a
// machine.
type fakeSys struct {
	t    *testing.T
	root string // contains sys/ and dev/
}

func newFakeSys(t *testing.T) *fakeSys {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"sys/class/block", "dev/mapper"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &fakeSys{t: t, root: root}
}

func (f *fakeSys) sys() string { return filepath.Join(f.root, "sys") }

func (f *fakeSys) write(rel, content string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeSys) mkdir(rel string) string {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(p, 0o755); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fakeSys) link(target, rel string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		f.t.Fatal(err)
	}
}

// dev makes a device node stand-in, so the /dev path resolves.
func (f *fakeSys) dev(name string) string {
	f.write("dev/"+name, "")
	return filepath.Join(f.root, "dev", name)
}

// usbStick lays out a SanDisk stick at sdb with one partition sdb1.
func (f *fakeSys) usbStick(serial string) {
	usb := sysRel("sys/devices/pci0000:00/0000:00:14.0/usb2/2-1")
	f.write(usb+"/idVendor", "0781")
	f.write(usb+"/idProduct", "5583")
	if serial != "" {
		f.write(usb+"/serial", serial)
	}
	disk := sysRel(usb + "/2-1:1.0/host3/target3:0:0/3:0:0:0/block/sdb")
	f.write(disk+"/removable", "1")
	f.mkdir(disk + "/sdb1")
	f.link(filepath.Join(f.root, disk+"/sdb1"), "sys/class/block/sdb1")
	f.link(filepath.Join(f.root, disk), "sys/class/block/sdb")
}

func TestAPlainUSBPartitionIsRemovableUnencryptedAndIdentified(t *testing.T) {
	f := newFakeSys(t)
	f.usbStick("4C530001120207115172")

	got := ProbeBlockDevice(f.sys(), f.dev("sdb1"))
	if !got.Removable {
		t.Error("not removable")
	}
	if got.USB != (USBIdentity{VID: "0781", PID: "5583", Serial: "4C530001120207115172"}) {
		t.Errorf("identity = %+v", got.USB)
	}
	if got.Encrypted == nil || *got.Encrypted {
		t.Errorf("encrypted = %v, want known false", got.Encrypted)
	}
}

func TestALUKSVolumeOnAStickIsEncryptedAndKeepsTheStickIdentity(t *testing.T) {
	f := newFakeSys(t)
	f.usbStick("AA00112233")
	f.write("sys/devices/virtual/block/dm-0/dm/uuid", "CRYPT-LUKS2-0a1b2c3d4e5f-luks-0a1b2c3d")
	f.link(filepath.Join(f.root, "sys/class/block/sdb1"), "sys/devices/virtual/block/dm-0/slaves/sdb1")
	f.link(filepath.Join(f.root, "sys/devices/virtual/block/dm-0"), "sys/class/block/dm-0")
	f.dev("dm-0")
	// What mountinfo shows as the source: the mapper name, a symlink.
	f.link("../dm-0", "dev/mapper/luks-0a1b2c3d")

	got := ProbeBlockDevice(f.sys(), filepath.Join(f.root, "dev/mapper/luks-0a1b2c3d"))
	if !got.Removable {
		t.Error("an opened LUKS stick is not removable: it would never be gated")
	}
	if got.Encrypted == nil || !*got.Encrypted {
		t.Errorf("encrypted = %v, want true", got.Encrypted)
	}
	if got.USB.VID != "0781" || got.USB.Serial != "AA00112233" {
		t.Errorf("identity of the stick under the dm layer = %+v", got.USB)
	}
}

func TestLVMOnLUKSIsEncrypted(t *testing.T) {
	f := newFakeSys(t)
	f.usbStick("S")
	f.write("sys/devices/virtual/block/dm-0/dm/uuid", "CRYPT-LUKS1-abc-luks")
	f.link(filepath.Join(f.root, "sys/class/block/sdb1"), "sys/devices/virtual/block/dm-0/slaves/sdb1")
	f.write("sys/devices/virtual/block/dm-1/dm/uuid", "LVM-xyz")
	f.link(filepath.Join(f.root, "sys/devices/virtual/block/dm-0"), "sys/devices/virtual/block/dm-1/slaves/dm-0")
	f.link(filepath.Join(f.root, "sys/devices/virtual/block/dm-1"), "sys/class/block/dm-1")

	got := ProbeBlockDevice(f.sys(), f.dev("dm-1"))
	if got.Encrypted == nil || !*got.Encrypted || !got.Removable {
		t.Errorf("LVM on LUKS on a stick: %+v (encrypted %v)", got, got.Encrypted)
	}
}

func TestAPlainDeviceMapperLayerIsNotEncryption(t *testing.T) {
	f := newFakeSys(t)
	f.usbStick("S")
	f.write("sys/devices/virtual/block/dm-0/dm/uuid", "LVM-xyz")
	f.link(filepath.Join(f.root, "sys/class/block/sdb1"), "sys/devices/virtual/block/dm-0/slaves/sdb1")
	f.link(filepath.Join(f.root, "sys/devices/virtual/block/dm-0"), "sys/class/block/dm-0")

	got := ProbeBlockDevice(f.sys(), f.dev("dm-0"))
	if got.Encrypted == nil || *got.Encrypted {
		t.Errorf("plain LVM: encrypted = %v, want false", got.Encrypted)
	}
}

func TestAnInternalDiskIsNotRemovableAndHasNoUSBIdentity(t *testing.T) {
	f := newFakeSys(t)
	disk := sysRel("sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda")
	f.write(disk+"/removable", "0")
	f.mkdir(disk + "/sda2")
	f.link(filepath.Join(f.root, disk+"/sda2"), "sys/class/block/sda2")

	got := ProbeBlockDevice(f.sys(), f.dev("sda2"))
	if got.Removable || got.USB.VID != "" {
		t.Errorf("internal disk: %+v", got)
	}
}

func TestASerialOfZerosIsNoSerial(t *testing.T) {
	f := newFakeSys(t)
	f.usbStick("000000000000")
	if got := ProbeBlockDevice(f.sys(), f.dev("sdb1")); got.USB.Serial != "" || got.USB.VID != "0781" {
		t.Errorf("identity = %+v, want vendor and product with no serial", got.USB)
	}
}

func TestUnreadableSysfsIsUnknownNotUnencrypted(t *testing.T) {
	f := newFakeSys(t)
	got := ProbeBlockDevice(f.sys(), f.dev("sdz1"))
	if got.Encrypted != nil || got.Removable {
		t.Errorf("no sysfs entry: %+v (encrypted %v), want all unknown", got, got.Encrypted)
	}
	if got := ProbeBlockDevice(f.sys(), "server:/export"); got.Encrypted != nil {
		t.Error("a network source was probed")
	}
}
