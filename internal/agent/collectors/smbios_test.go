package collectors

import "testing"

func TestSMBIOSSystemUUID(t *testing.T) {
	// Type 0 (BIOS) with one string, then type 1 (system) with a UUID.
	t0 := []byte{0, 0x12, 0, 0, 1, 2, 0, 0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	t0 = append(t0, "Vendor\x00\x00"...)
	t1 := make([]byte, 0x1b)
	t1[0], t1[1] = 1, 0x1b
	copy(t1[8:], []byte{0x44, 0x45, 0x4c, 0x4c, 0x4c, 0x00, 0x10, 0x80, 0x80, 0x31, 0xb1, 0xc0, 0x4f, 0x00, 0x00, 0x01})
	t1 = append(t1, 0, 0)
	table := append(t0, t1...)
	raw := append([]byte{0, 3, 4, 0, byte(len(table)), 0, 0, 0}, table...)
	if got := smbiosSystemUUID(raw); got != "4c4c4544-004c-8010-8031-b1c04f000001" {
		t.Fatalf("uuid = %q", got)
	}
	if smbiosSystemUUID(raw[:12]) != "" || smbiosSystemUUID(nil) != "" {
		t.Fatal("a cut table must give no uuid")
	}
}
