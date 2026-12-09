package filecrypt

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func key(t *testing.T, id string) Key {
	k := make([]byte, 32)
	rand.Read(k)
	return Key{ID: id, Key: k}
}

func TestRoundTripAndTampering(t *testing.T) {
	k := key(t, "k1")
	keys := Keys{"k1": k.Key}
	for _, size := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 17} {
		plain := make([]byte, size)
		rand.Read(plain)
		var enc bytes.Buffer
		if err := Encrypt(&enc, bytes.NewReader(plain), k, Header{Name: "a.xlsx", TenantID: "t"}); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if size > 16 && bytes.Contains(enc.Bytes(), plain[:16]) {
			t.Fatalf("size %d: plaintext visible", size)
		}
		var out bytes.Buffer
		h, err := Decrypt(&out, bytes.NewReader(enc.Bytes()), keys)
		if err != nil || !bytes.Equal(out.Bytes(), plain) || h.Name != "a.xlsx" || h.Size != int64(size) {
			t.Fatalf("size %d: decrypt %v", size, err)
		}
		if size >= ChunkSize+1 {
			// Truncated at a chunk boundary: the remaining last chunk lacks the flag.
			full := enc.Bytes()
			trunc := full[:len(full)-((size%ChunkSize)+16)] // drop the final chunk
			if _, err := Decrypt(&bytes.Buffer{}, bytes.NewReader(trunc), keys); !errors.Is(err, ErrDamaged) {
				t.Fatalf("size %d: truncation not detected: %v", size, err)
			}
		}
		flipped := append([]byte{}, enc.Bytes()...)
		flipped[len(flipped)-1] ^= 1
		if _, err := Decrypt(&bytes.Buffer{}, bytes.NewReader(flipped), keys); !errors.Is(err, ErrDamaged) {
			t.Fatalf("size %d: tampering not detected: %v", size, err)
		}
	}
	var enc bytes.Buffer
	Encrypt(&enc, bytes.NewReader([]byte("x")), k, Header{})
	if _, err := Decrypt(&bytes.Buffer{}, bytes.NewReader(enc.Bytes()), Keys{}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key = %v", err)
	}
	if _, err := Decrypt(&bytes.Buffer{}, bytes.NewReader([]byte("PK\x03\x04")), keys); !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("not encrypted = %v", err)
	}
}
