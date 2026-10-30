package deploykey_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/deploykey"
	"github.com/dataspace-security/dssone/internal/server/pki"
)

// Moving a live deployment onto the customer's own key manager, and back off it.
//
// This is the commercial point of customer-managed keys. A bank does not buy the
// product twice: they buy it, deploy it, and then their security team asks for
// the keys. If the only route onto a managed key were a fresh install, the
// answer to "can we move the deployment we already have" would be no -- which in
// practice means re-minting every tenant CA and re-enrolling every endpoint.

// localWrapper is a key manager that happens to live in this process, so the
// migration can be exercised without a network. What is under test is that the
// two sides of the rotation are sealers of different *kinds* with different
// on-disk formats -- not where the wrapping key physically sits.
type localWrapper struct{ aead cipher.AEAD }

func newLocalWrapper(t *testing.T) *localWrapper {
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
	return &localWrapper{aead: aead}
}

func (l *localWrapper) Name() string { return "fake-kms:test/key" }

func (l *localWrapper) Wrap(_ context.Context, dek []byte) ([]byte, error) {
	nonce := make([]byte, l.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return l.aead.Seal(nonce, nonce, dek, nil), nil
}

func (l *localWrapper) Unwrap(_ context.Context, wrapped []byte) ([]byte, error) {
	n := l.aead.NonceSize()
	if len(wrapped) < n {
		return nil, io.ErrUnexpectedEOF
	}
	return l.aead.Open(nil, wrapped[:n], wrapped[n:], nil)
}

func managedKey(t *testing.T) *pki.EnvelopeSealer {
	t.Helper()
	s, err := pki.NewEnvelopeSealer(newLocalWrapper(t))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestADeploymentMigratesOntoAKeyManager(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	local := newKey(t)
	if _, err := deploykey.Verify(ctx, f.db, local, deploykey.Options{}); err != nil {
		t.Fatalf("establish the local key: %v", err)
	}
	f.seedSecrets(t, local)

	managed := managedKey(t)
	result, err := deploykey.Rekey(ctx, f.db, local, managed, quiet())
	if err != nil {
		t.Fatalf("rekey onto a key manager: %v", err)
	}
	if result.Resealed != 2 {
		t.Fatalf("re-sealed %d secrets, want 2", result.Resealed)
	}

	// The plaintext survived exactly. This is the property a customer would
	// otherwise discover months later, as a CA that no longer signs.
	ca, siem := f.readSealed(t)
	for name, pair := range map[string]struct{ sealed, want []byte }{
		"ca":   {ca, []byte(caSecret)},
		"siem": {siem, []byte(siemSecret)},
	} {
		got, err := managed.Open(ctx, pair.sealed)
		if err != nil {
			t.Fatalf("%s does not open under the key manager: %v", name, err)
		}
		if string(got) != string(pair.want) {
			t.Fatalf("%s came back as %q", name, got)
		}
	}

	// Every value is now in the envelope format, which is how an operator can
	// tell at a glance which key a database is on.
	if string(ca[:4]) != "DSKW" {
		t.Fatalf("the CA was not re-sealed into the envelope format: %x", ca[:8])
	}

	// The deployment is on the managed key, and the old local key is not it.
	if _, err := deploykey.Verify(ctx, f.db, managed, deploykey.Options{}); err != nil {
		t.Fatalf("the managed key does not verify after migration: %v", err)
	}
	if _, err := deploykey.Verify(ctx, f.db, local, deploykey.Options{}); err == nil {
		t.Fatal("the abandoned local key still verifies")
	}
	if _, err := local.Open(ctx, ca); err == nil {
		t.Fatal("the CA key still opens under the abandoned local key")
	}
}

// The other direction has to work too. A customer that adopts a key manager and
// then changes their mind, or has to hand the deployment to somebody else, must
// not be stuck on it.
func TestADeploymentMigratesBackOffAKeyManager(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	managed := managedKey(t)
	if _, err := deploykey.Verify(ctx, f.db, managed, deploykey.Options{}); err != nil {
		t.Fatalf("establish the managed key: %v", err)
	}
	f.seedSecrets(t, managed)

	local := newKey(t)
	if _, err := deploykey.Rekey(ctx, f.db, managed, local, quiet()); err != nil {
		t.Fatalf("rekey off a key manager: %v", err)
	}
	if _, err := deploykey.Verify(ctx, f.db, local, deploykey.Options{}); err != nil {
		t.Fatalf("the local key does not verify after migration: %v", err)
	}

	ca, _ := f.readSealed(t)
	got, err := local.Open(ctx, ca)
	if err != nil {
		t.Fatalf("the CA does not open under the local key: %v", err)
	}
	if string(got) != caSecret {
		t.Fatalf("the CA came back as %q", got)
	}
}

// Rotating from one managed key to another is the customer's own key-rotation
// policy, exercised on our side. Nothing about it is special, which is the point.
func TestARotationBetweenTwoManagedKeys(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	first := managedKey(t)
	if _, err := deploykey.Verify(ctx, f.db, first, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	f.seedSecrets(t, first)

	second := managedKey(t)
	if _, err := deploykey.Rekey(ctx, f.db, first, second, quiet()); err != nil {
		t.Fatalf("rekey: %v", err)
	}

	ca, _ := f.readSealed(t)
	if _, err := second.Open(ctx, ca); err != nil {
		t.Fatalf("the CA does not open under the new managed key: %v", err)
	}
	if _, err := first.Open(ctx, ca); err == nil {
		t.Fatal("the CA still opens under the previous managed key")
	}
}

// A sealer holding no key material cannot be fingerprinted, so the stored
// fingerprint is null. The startup check must keep working -- it opens a canary
// and never compares fingerprints to decide anything.
func TestAManagedKeyRecordsNoFingerprintAndStillVerifies(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	managed := managedKey(t)
	if _, err := deploykey.Verify(ctx, f.db, managed, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	record, err := f.db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if len(record.Fingerprint) != 0 {
		t.Fatalf("a sealer holding no key material produced a fingerprint: %x", record.Fingerprint)
	}

	outcome, err := deploykey.Verify(ctx, f.db, managed, deploykey.Options{})
	if err != nil {
		t.Fatalf("second start: %v", err)
	}
	if outcome != deploykey.Verified {
		t.Fatalf("outcome %v, want Verified", outcome)
	}
}

// Two different managed keys have no fingerprints to compare, so the same-key
// guard cannot see they differ. It must let the rotation proceed rather than
// refuse on "I cannot tell" -- refusing would make rotation impossible for
// exactly the deployments most likely to have a rotation policy.
func TestTwoManagedKeysAreNotMistakenForTheSameKey(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	first := managedKey(t)
	if _, err := deploykey.Verify(ctx, f.db, first, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	if _, err := deploykey.Rekey(ctx, f.db, first, managedKey(t), quiet()); err != nil {
		t.Fatalf("rotation between two unfingerprintable keys was refused: %v", err)
	}
}
