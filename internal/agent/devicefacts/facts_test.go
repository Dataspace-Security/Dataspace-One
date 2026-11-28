package devicefacts

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestPrimaryIPPrefersPrivateAndSkipsLoopbackAndBridges(t *testing.T) {
	ifs := []iface{
		{Name: "lo", Up: true, Loop: true, Addrs: []net.IP{net.ParseIP("127.0.0.1")}},
		{Name: "docker0", Up: true, Addrs: []net.IP{net.ParseIP("172.17.0.1")}},
		{Name: "eth1", Up: false, Addrs: []net.IP{net.ParseIP("10.9.9.9")}},
		{Name: "wlan0", Up: true, Addrs: []net.IP{net.ParseIP("fe80::1"), net.ParseIP("203.0.113.7")}},
		{Name: "eth0", Up: true, Addrs: []net.IP{net.ParseIP("169.254.3.3"), net.ParseIP("10.20.4.118")}},
	}
	if got := primaryIP(ifs); got != "10.20.4.118" {
		t.Fatalf("primaryIP = %q, want the private address", got)
	}
	if got := primaryIP(ifs[:4]); got != "203.0.113.7" {
		t.Fatalf("without a private address primaryIP = %q, want the public one", got)
	}
	if got := primaryIP(ifs[:3]); got != "" {
		t.Fatalf("with only loopback, a bridge and a down link primaryIP = %q, want none", got)
	}
}

func TestCollectorCachesSlowProbesAndDropsImpossibleDisk(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	encCalls, userCalls := 0, 0
	disk := func() (int64, int64, bool) { return 212 << 30, 476 << 30, true }
	c := NewWith(Probes{
		User:       func() string { userCalls++; return "sanjay.b" },
		IP:         func() string { return "10.20.4.118" },
		Encryption: func() (string, string) { encCalls++; return protocol.DiskEncryptionOn, "BitLocker" },
		Disk:       func() (int64, int64, bool) { return disk() },
	}, func() time.Time { return now })
	f := c.Collect()
	if f.PrimaryUser != "sanjay.b" || f.IPAddress != "10.20.4.118" || f.DiskEncryption != "on" ||
		f.DiskEncryptionMethod != "BitLocker" || f.DiskFreeBytes != 212<<30 || f.DiskTotalBytes != 476<<30 {
		t.Fatalf("facts = %+v", f)
	}
	now = now.Add(time.Minute)
	c.Collect()
	if encCalls != 1 || userCalls != 1 {
		t.Fatalf("probes re-run within their cache: enc=%d user=%d", encCalls, userCalls)
	}
	now = now.Add(7 * time.Hour)
	disk = func() (int64, int64, bool) { return 10, 5, true } // free > total: not believed
	f = c.Collect()
	if encCalls != 2 || userCalls != 2 {
		t.Fatalf("probes not re-run after their cache: enc=%d user=%d", encCalls, userCalls)
	}
	if f.DiskFreeBytes != 0 || f.DiskTotalBytes != 0 {
		t.Fatalf("an impossible disk reading was reported: %+v", f)
	}
}

func TestCollectorLeavesUnknownEncryptionEmpty(t *testing.T) {
	c := NewWith(Probes{Encryption: func() (string, string) { return "", "" }}, nil)
	f := c.Collect()
	if f.DiskEncryption != "" || f.DiskEncryptionMethod != "" {
		t.Fatalf("unknown encryption reported as %q/%q", f.DiskEncryption, f.DiskEncryptionMethod)
	}
	off := NewWith(Probes{Encryption: func() (string, string) { return protocol.DiskEncryptionOff, "LUKS" }}, nil)
	if f := off.Collect(); f.DiskEncryptionMethod != "" {
		t.Fatalf("a method was reported for an unencrypted disk: %+v", f)
	}
}

// Low 14: a probe that could not tell is asked again soon, not after 6 h.
func TestAFailedEncryptionProbeIsRetriedSoon(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	calls, state := 0, ""
	c := NewWith(Probes{Encryption: func() (string, string) { calls++; return state, "" }}, func() time.Time { return now })
	c.Collect()
	now = now.Add(encryptionRetry)
	state = protocol.DiskEncryptionOn
	if f := c.Collect(); calls != 2 || f.DiskEncryption != "on" {
		t.Fatalf("calls %d, facts %+v: want a retry after %s", calls, f, encryptionRetry)
	}
	now = now.Add(encryptionRetry)
	c.Collect()
	if calls != 2 {
		t.Errorf("a known state was re-probed within its 6 h cache: %d calls", calls)
	}
}

func TestRootSource(t *testing.T) {
	mounts := "sysfs /sys sysfs rw 0 0\n/dev/mapper/vg-root / ext4 rw 0 0\nproc /proc proc rw 0 0\n"
	if got := rootSource(strings.NewReader(mounts)); got != "/dev/mapper/vg-root" {
		t.Fatalf("rootSource = %q", got)
	}
	if got := rootSource(strings.NewReader("overlay /var/lib overlay rw 0 0\n")); got != "" {
		t.Fatalf("rootSource with no / = %q", got)
	}
}

func mk(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxEncryptionFindsLUKSUnderLVM(t *testing.T) {
	root := t.TempDir()
	sys, dev := filepath.Join(root, "sys"), filepath.Join(root, "dev")
	// dm-1 (the LV) sits on dm-0 (the LUKS mapping), which sits on nvme0n1p3.
	mk(t, filepath.Join(sys, "block", "dm-1", "dm", "uuid"), "LVM-abc\n")
	mk(t, filepath.Join(sys, "block", "dm-0", "dm", "uuid"), "CRYPT-LUKS2-1234-luks\n")
	if err := os.MkdirAll(filepath.Join(sys, "block", "dm-1", "slaves"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(sys, "block", "dm-0"), filepath.Join(sys, "block", "dm-1", "slaves", "dm-0")); err != nil {
		t.Fatal(err)
	}
	mk(t, filepath.Join(dev, "dm-1"), "")
	if err := os.MkdirAll(filepath.Join(dev, "mapper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../dm-1", filepath.Join(dev, "mapper", "vg-root")); err != nil {
		t.Fatal(err)
	}
	if s, m := linuxEncryption("/dev/mapper/vg-root", sys, dev); s != protocol.DiskEncryptionOn || m != "LUKS" {
		t.Fatalf("LVM on LUKS = %q/%q, want on/LUKS", s, m)
	}

	// A plain partition: no dm uuid anywhere, so off.
	mk(t, filepath.Join(sys, "block", "sda", "sda2", "size"), "100\n")
	if err := os.MkdirAll(filepath.Join(sys, "class", "block"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(sys, "block", "sda", "sda2"), filepath.Join(sys, "class", "block", "sda2")); err != nil {
		t.Fatal(err)
	}
	if s, _ := linuxEncryption("/dev/sda2", sys, dev); s != protocol.DiskEncryptionOff {
		t.Fatalf("plain partition = %q, want off", s)
	}
	// Something that is not a block device: unknown, never "off".
	if s, _ := linuxEncryption("overlay", sys, dev); s != "" {
		t.Fatalf("overlay root = %q, want unknown", s)
	}
	if s, _ := linuxEncryption("/dev/nosuch", sys, dev); s != "" {
		t.Fatalf("unresolvable root = %q, want unknown", s)
	}
}

func TestLinuxSessionUser(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"0", "120", "1001", "1000", "65534"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	names := map[string]string{"1000": "neha.s", "1001": "ravi.k"}
	got := linuxSessionUser(dir, 1000, func(uid string) string { return names[uid] })
	if got != "neha.s" {
		t.Fatalf("session user = %q, want the lowest person uid", got)
	}
	if got := linuxSessionUser(filepath.Join(dir, "missing"), 1000, func(string) string { return "x" }); got != "" {
		t.Fatalf("no /run/user = %q", got)
	}
}

func TestWindowsAndMacEncryptionParsers(t *testing.T) {
	if s, m := windowsEncryption([]byte(`{"ProtectionStatus":1,"ConversionStatus":1}`)); s != "on" || m != "BitLocker" {
		t.Fatalf("BitLocker on = %q/%q", s, m)
	}
	if s, _ := windowsEncryption([]byte(`{"ProtectionStatus":0,"ConversionStatus":0}`)); s != "off" {
		t.Fatalf("BitLocker off = %q", s)
	}
	if s, _ := windowsEncryption([]byte(`garbage`)); s != "" {
		t.Fatalf("unparseable BitLocker = %q, want unknown", s)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>FileVault</key><true/><key>FilesystemType</key><string>apfs</string></dict></plist>`
	if s, m := macEncryption([]byte(plist)); s != "on" || m != "FileVault" {
		t.Fatalf("FileVault on = %q/%q", s, m)
	}
	if s, _ := macEncryption([]byte("nope")); s != "" {
		t.Fatalf("unparseable plist = %q", s)
	}
}
