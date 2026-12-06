package held_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/held"
)

func TestAMismatchOrABadSignatureAdmitsNothing(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	file := []byte("the package bytes")
	sum := sha256.Sum256(file)
	sig := ed25519.Sign(priv, held.SigningBytes(file))

	got, err := held.Admit(file, hex.EncodeToString(sum[:]), pub, sig)
	if err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("admit = %s %v", got, err)
	}
	raw := ed25519.Sign(priv, file)
	if _, err := held.Admit(file, hex.EncodeToString(sum[:]), pub, raw); err != held.ErrSignature {
		t.Fatalf("a signature over the raw file was admitted: %v", err)
	}
	if _, err := held.Admit(file, strings.Repeat("ab", 32), pub, sig); err != held.ErrHash {
		t.Fatalf("wrong hash: %v", err)
	}
	if _, err := held.Admit([]byte("other bytes"), hex.EncodeToString(sum[:]), pub, sig); err != held.ErrHash {
		t.Fatalf("other file: %v", err)
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0xff
	if _, err := held.Admit(file, hex.EncodeToString(sum[:]), pub, bad); err != held.ErrSignature {
		t.Fatalf("bad signature: %v", err)
	}
	if _, err := held.Admit(nil, hex.EncodeToString(sum[:]), pub, sig); err != held.ErrEmpty {
		t.Fatalf("empty: %v", err)
	}
}
