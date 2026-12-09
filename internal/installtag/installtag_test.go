package installtag

import (
	"bytes"
	"encoding/binary"
	"testing"
)

const code = "dsone1.aHR0cHM6Ly9vbmUuZXhhbXBsZS5jb206ODQ0M3xkc2RscF9lbnRfQUJDMTIz"

// fakePE is the smallest header layout Stamp reads: MZ, e_lfanew, PE, a
// COFF header and a PE32+ optional header with data directories.
func fakePE(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 1024)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x80+24:], 0x20b)
	return b
}

func secDir(b []byte) (uint32, uint32) {
	off, _ := securityDir(b)
	return binary.LittleEndian.Uint32(b[off:]), binary.LittleEndian.Uint32(b[off+4:])
}

func TestAnUnsignedExecutableGetsTheTagAppended(t *testing.T) {
	exe := fakePE(t)
	out, err := Stamp(exe, code)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out[:len(exe)], exe) {
		t.Fatal("the executable itself was changed")
	}
	if Find(tail(out)) != code {
		t.Fatal("tag not found")
	}
	if a, s := secDir(out); a != 0 || s != 0 {
		t.Fatal("an unsigned file gained a certificate table")
	}
}

// A signed executable: the tag joins the certificate table, whose directory
// size and last entry's length grow to cover it, so the table still ends the
// file and the signed bytes are unchanged.
func TestASignedExecutableKeepsItsTableConsistent(t *testing.T) {
	exe := fakePE(t)
	cert := make([]byte, 13) // WIN_CERTIFICATE: dwLength 13, padded to 16
	binary.LittleEndian.PutUint32(cert, 13)
	binary.LittleEndian.PutUint16(cert[4:], 0x0200)
	binary.LittleEndian.PutUint16(cert[6:], 0x0002)
	cert = append(cert, 0, 0, 0)
	off, _ := securityDir(exe)
	binary.LittleEndian.PutUint32(exe[off:], uint32(len(exe)))
	binary.LittleEndian.PutUint32(exe[off+4:], uint32(len(cert)))
	signed := append(exe, cert...)

	out, err := Stamp(signed, code)
	if err != nil {
		t.Fatal(err)
	}
	addr, size := secDir(out)
	if int(addr)+int(size) != len(out) || size%8 != 0 {
		t.Fatalf("table at %d size %d, file %d", addr, size, len(out))
	}
	if l := binary.LittleEndian.Uint32(out[addr:]); int(addr)+int(l) != len(out) {
		t.Fatalf("certificate length %d does not reach the end", l)
	}
	// Everything before the directory entry is untouched, and the signature
	// blob itself is unchanged apart from its length field.
	if !bytes.Equal(out[:off], signed[:off]) || !bytes.Equal(out[addr+4:addr+13], signed[addr+4:addr+13]) {
		t.Fatal("signed bytes changed")
	}
	if Find(tail(out)) != code {
		t.Fatal("tag not found")
	}
	// Stamping again (a re-download) still finds one code: the newest.
	again, _ := Stamp(out, "dsone1.c2Vjb25kLWNvZGUtZm9yLWEtdGVzdA")
	if Find(again) != "dsone1.c2Vjb25kLWNvZGUtZm9yLWEtdGVzdA" {
		t.Fatal("restamp")
	}
}

func TestOnlyCodesAreStampedOrFound(t *testing.T) {
	if _, err := Stamp(fakePE(t), "not a code"); err != ErrBadTag {
		t.Fatalf("err %v", err)
	}
	if _, err := Stamp([]byte("plain text"), code); err != ErrNotPE {
		t.Fatalf("err %v", err)
	}
	if Find([]byte("DSSONE-ENROL-TAG1:rm -rf /\x00")) != "" {
		t.Fatal("found a non-code")
	}
	for in, want := range map[string]string{
		"https://one.example.com/dl/" + code + "/DSSOneSetup.exe":                   code,
		"DSS-ONE-Agent_" + code + ".deb":                                            code,
		"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://x/dl/" + code + "/a.exe\r\n": code,
		"nothing here": "",
	} {
		if got := CodeIn([]byte(in)); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func tail(b []byte) []byte {
	if len(b) > TailSize {
		return b[len(b)-TailSize:]
	}
	return b
}
