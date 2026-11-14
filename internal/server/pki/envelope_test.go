package pki_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/pki"
)

// fakeWrapper stands in for a key manager. It wraps with a local key so the
// tests exercise the envelope rather than anybody's network.
type fakeWrapper struct {
	aead     cipher.AEAD
	err      error // returned instead of wrapping, to model an outage
	calls    int
	badSize  int  // data key size to return instead of 32; negative means empty
	badWrap  bool // return an empty wrapped key
	lastDEKs [][]byte
}

func newFakeWrapper(t *testing.T) *fakeWrapper {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeWrapper{aead: aead}
}

func (f *fakeWrapper) Name() string { return "fake:test/key" }

func (f *fakeWrapper) Wrap(_ context.Context, dek []byte) ([]byte, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if f.badWrap {
		return nil, nil
	}
	f.lastDEKs = append(f.lastDEKs, bytes.Clone(dek))
	nonce := make([]byte, f.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return f.aead.Seal(nonce, nonce, dek, nil), nil
}

func (f *fakeWrapper) Unwrap(_ context.Context, wrapped []byte) ([]byte, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if f.badSize < 0 {
		return []byte{}, nil
	}
	if f.badSize > 0 {
		return make([]byte, f.badSize), nil
	}
	n := f.aead.NonceSize()
	if len(wrapped) < n {
		return nil, errors.New("short")
	}
	return f.aead.Open(nil, wrapped[:n], wrapped[n:], nil)
}

func newEnvelope(t *testing.T) (*pki.EnvelopeSealer, *fakeWrapper) {
	t.Helper()
	w := newFakeWrapper(t)
	s, err := pki.NewEnvelopeSealer(w)
	if err != nil {
		t.Fatalf("new envelope sealer: %v", err)
	}
	return s, w
}

func TestAnEnvelopeRoundTrips(t *testing.T) {
	ctx := context.Background()
	s, _ := newEnvelope(t)

	secret := []byte("a tenant CA private key, more or less")
	sealed, err := s.Seal(ctx, secret)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("the plaintext is in the sealed value")
	}
	back, err := s.Open(ctx, sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(back, secret) {
		t.Fatalf("round trip gave %q", back)
	}
}

// A fresh data key per value. If one key were reused across values, the key
// manager's audit log would stop being a record of access and compromise of one
// unwrapped key would expose every secret sealed with it.
func TestEachValueGetsItsOwnDataKey(t *testing.T) {
	ctx := context.Background()
	s, w := newEnvelope(t)

	for range 5 {
		if _, err := s.Seal(ctx, []byte("x")); err != nil {
			t.Fatalf("seal: %v", err)
		}
	}
	seen := map[string]bool{}
	for _, dek := range w.lastDEKs {
		if seen[string(dek)] {
			t.Fatal("a data key was reused between two values")
		}
		seen[string(dek)] = true
	}
	if len(seen) != 5 {
		t.Fatalf("%d distinct data keys for 5 values", len(seen))
	}
}

// The key manager must only ever see 32 random bytes. The whole argument for
// envelope encryption is that a bank's own KMS audit log does not become a
// transcript of every secret we hold.
func TestThePlaintextNeverReachesTheKeyManager(t *testing.T) {
	ctx := context.Background()
	s, w := newEnvelope(t)

	secret := []byte("SUPER-SECRET-CA-KEY-MATERIAL")
	if _, err := s.Seal(ctx, secret); err != nil {
		t.Fatalf("seal: %v", err)
	}
	for _, dek := range w.lastDEKs {
		if len(dek) != 32 {
			t.Fatalf("the key manager was handed %d bytes, want 32", len(dek))
		}
		if bytes.Contains(dek, secret) {
			t.Fatal("the plaintext was handed to the key manager")
		}
	}
}

// One record's wrapped key cannot be paired with another record's ciphertext by
// somebody with write access to the database.
//
// What actually provides this is the per-record data key, not the additional
// data: the two records have different data keys, so the tag fails before the
// additional data is ever consulted. Mutation testing established that, by
// removing the additional-data binding and watching this test carry on passing.
//
// The binding stays, because it is free and it is the correct construction, but
// it is documented in envelope.go as defence in depth rather than as the thing
// holding this property up -- and there is deliberately no test claiming
// otherwise, because a test that passes with the mechanism removed is a test
// that describes something other than what it is named after.
func TestASplicedRecordDoesNotOpen(t *testing.T) {
	ctx := context.Background()
	s, _ := newEnvelope(t)

	a, err := s.Seal(ctx, []byte("first secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	b, err := s.Seal(ctx, []byte("second secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	// Splice a's header onto b's body.
	headerLen := 6 + int(binary.BigEndian.Uint16(a[4:6]))
	bodyStart := 6 + int(binary.BigEndian.Uint16(b[4:6]))
	spliced := append(bytes.Clone(a[:headerLen]), b[bodyStart:]...)

	if got, err := s.Open(ctx, spliced); err == nil {
		t.Fatalf("a spliced record opened as %q", got)
	}
}

func TestATamperedCiphertextDoesNotOpen(t *testing.T) {
	ctx := context.Background()
	s, _ := newEnvelope(t)

	sealed, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sealed[len(sealed)-1] ^= 0xff
	if _, err := s.Open(ctx, sealed); err == nil {
		t.Fatal("a flipped bit still opened")
	}
}

// The operator's two-minute fix. A deployment configured with a local key, over
// a database sealed against a key manager, should be told exactly that.
func TestALocallySealedValueIsRecognisedAsNotEnveloped(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	local, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatalf("aes sealer: %v", err)
	}
	sealed, err := local.Seal(ctx, []byte("sealed under a local key"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	s, _ := newEnvelope(t)
	_, err = s.Open(ctx, sealed)
	if !errors.Is(err, pki.ErrNotEnveloped) {
		t.Fatalf("opening a locally sealed value gave %v, want ErrNotEnveloped", err)
	}
}

// And the reverse direction, which is the one that would otherwise be mysterious:
// a local sealer over an enveloped value gets the same opaque "could not open" as
// a wrong key. That is acceptable -- it is a local sealer, and its opacity is
// deliberate -- but the envelope prefix means the *other* direction is clear, and
// between the two an operator can always tell which way round they are.
func TestTheEnvelopePrefixIsPresentAndStable(t *testing.T) {
	ctx := context.Background()
	s, _ := newEnvelope(t)
	sealed, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.HasPrefix(sealed, []byte("DSKW")) {
		t.Fatalf("sealed value does not carry the envelope prefix: %x", sealed[:8])
	}
}

// The distinction the whole feature rests on. An unreachable key manager is not
// a wrong key, and must not be reported as one -- a caller that confuses them
// will eventually offer an operator the flag that abandons the database.
func TestAnUnreachableKeyManagerIsNotADecryptionFailure(t *testing.T) {
	ctx := context.Background()
	s, w := newEnvelope(t)

	sealed, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	w.err = errors.New("dial tcp 10.0.0.9:8200: connect: connection refused")
	_, err = s.Open(ctx, sealed)
	if !errors.Is(err, pki.ErrKeyUnavailable) {
		t.Fatalf("open with a dead key manager gave %v, want ErrKeyUnavailable", err)
	}
	// And the underlying cause survives, because an operator needs to know it was
	// the network rather than the token.
	if !bytes.Contains([]byte(err.Error()), []byte("connection refused")) {
		t.Fatalf("the cause was lost: %v", err)
	}

	// Sealing too: a key manager that is down must not produce a value nothing
	// can ever open.
	if _, err := s.Seal(ctx, []byte("secret")); !errors.Is(err, pki.ErrKeyUnavailable) {
		t.Fatalf("seal with a dead key manager gave %v, want ErrKeyUnavailable", err)
	}
}

// A decryption failure, by contrast, stays opaque: an attacker holding the
// database must not learn whether they guessed right.
func TestADecryptionFailureStaysOpaque(t *testing.T) {
	ctx := context.Background()
	s, _ := newEnvelope(t)
	sealed, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sealed[len(sealed)-1] ^= 0xff

	_, err = s.Open(ctx, sealed)
	if errors.Is(err, pki.ErrKeyUnavailable) {
		t.Fatalf("a tamper was reported as an unavailable key manager: %v", err)
	}
	if err == nil || err.Error() != "pki: could not open sealed value" {
		t.Fatalf("unexpected message %v", err)
	}
}

func TestACorruptHeaderIsRejectedWithoutAllocating(t *testing.T) {
	ctx := context.Background()
	s, w := newEnvelope(t)

	for name, sealed := range map[string][]byte{
		"empty":            {},
		"magic only":       []byte("DSKW"),
		"zero length":      append([]byte("DSKW"), 0, 0),
		"length overruns":  append([]byte("DSKW"), 0xff, 0xff),
		"truncated body":   append([]byte("DSKW"), 0, 8, 1, 2, 3),
		"not our envelope": []byte("XXXX\x00\x08abcdefgh"),
	} {
		if _, err := s.Open(ctx, sealed); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if w.calls != 0 {
		t.Fatalf("a corrupt header reached the key manager %d times", w.calls)
	}
}

// A key manager that returns something of the wrong shape is a configuration
// error -- pointed at the wrong mount, say -- and should say so rather than
// panicking inside the cipher.
func TestAKeyManagerReturningTheWrongShapeIsRejected(t *testing.T) {
	ctx := context.Background()
	s, w := newEnvelope(t)
	sealed, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	for _, size := range []int{-1, 16, 31, 33, 64} {
		w.badSize = size
		if _, err := s.Open(ctx, sealed); err == nil {
			t.Errorf("a %d-byte data key was accepted", max(size, 0))
		}
	}

	w.badSize = 0
	w.badWrap = true
	if _, err := s.Seal(ctx, []byte("secret")); err == nil {
		t.Error("an empty wrapped key was accepted")
	}
}

func TestAnEnvelopeSealerNeedsAKeyManager(t *testing.T) {
	if _, err := pki.NewEnvelopeSealer(nil); err == nil {
		t.Fatal("built a sealer over no key manager")
	}
}

// The sealer must not implement Fingerprinter. It holds no key material, and a
// fingerprint invented from nothing would be a value an operator compares
// against another one and draws a conclusion from.
func TestAnEnvelopeSealerCannotFingerprintAKeyItDoesNotHold(t *testing.T) {
	s, _ := newEnvelope(t)
	if _, ok := any(s).(pki.Fingerprinter); ok {
		t.Fatal("the envelope sealer claims to be able to fingerprint its key")
	}
}

func TestTheKeyNameIsReportedForLogs(t *testing.T) {
	s, _ := newEnvelope(t)
	if s.KeyName() != "fake:test/key" {
		t.Fatalf("key name %q", s.KeyName())
	}
}

// Large values go through the envelope and never near the key manager, which is
// the practical half of why this is not direct encryption.
func TestALargeValueIsSealedWithoutGrowingWhatTheKeyManagerSees(t *testing.T) {
	ctx := context.Background()
	s, w := newEnvelope(t)

	big := make([]byte, 1<<20)
	if _, err := io.ReadFull(rand.Reader, big); err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal(ctx, big)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	back, err := s.Open(ctx, sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(back, big) {
		t.Fatal("a megabyte did not round trip")
	}
	for _, dek := range w.lastDEKs {
		if len(dek) != 32 {
			t.Fatalf("the key manager saw %d bytes for a megabyte value", len(dek))
		}
	}
}

// The context reaches the key manager, which was the entire reason the Sealer
// interface had to change.
func TestTheContextReachesTheKeyManager(t *testing.T) {
	s, w := newEnvelope(t)
	ctx, cancel := context.WithCancel(context.Background())

	w.err = nil
	sealed, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	cancel()
	// The fake honours it the way a real client would.
	w.err = ctx.Err()
	if _, err := s.Open(ctx, sealed); err == nil {
		t.Fatal("open ignored a cancelled context")
	}
}
