package patch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// These tests need Postgres (storetest); they have NOT been run on the
// authoring host, which has no Go toolchain.

func newRotationService(t *testing.T) *Service {
	t.Helper()
	sealer, err := pki.NewAESSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(storetest.Start(t).DB, nil, sealer, Options{})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return s
}

func decodeRotation(t *testing.T, r protocol.SignedPatchKeyRotation) protocol.PatchKeyRotation {
	t.Helper()
	var d protocol.PatchKeyRotation
	if err := json.Unmarshal(r.Doc, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRotationDocumentVerifiesUnderTheOldKeyOnly(t *testing.T) {
	ctx := context.Background()
	s := newRotationService(t)
	oldPub := ed25519.PublicKey(s.SigningPublicKey())

	res, err := s.RotateSigningKey(ctx, "test", "scheduled rotation", false)
	if err != nil {
		t.Fatal(err)
	}
	newPub := ed25519.PublicKey(s.SigningPublicKey())
	if bytes.Equal(oldPub, newPub) {
		t.Fatal("the in-memory signer was not swapped after commit")
	}
	if res.OldKeyID != manifest.KeyID(oldPub) || res.NewKeyID != manifest.KeyID(newPub) {
		t.Fatalf("result key ids = %+v", res)
	}

	docs, err := s.PendingRotations(ctx, res.Seq-1)
	if err != nil || len(docs) != 1 {
		t.Fatalf("pending = %d, err %v", len(docs), err)
	}
	signed := protocol.PatchKeyRotationSignedBytes(docs[0].Doc)
	if !ed25519.Verify(oldPub, signed, docs[0].Signature) {
		t.Error("the rotation document does not verify under the OLD key")
	}
	if ed25519.Verify(newPub, signed, docs[0].Signature) {
		t.Error("the rotation document verifies under the NEW key; it must chain from the old one")
	}
	if docs[0].SignerKeyID != manifest.KeyID(oldPub) {
		t.Errorf("signer key id = %s", docs[0].SignerKeyID)
	}
	d := decodeRotation(t, docs[0])
	if d.Seq != res.Seq || len(d.AddKeys) != 1 || !bytes.Equal(d.AddKeys[0], newPub) || len(d.RevokeKeyIDs) != 0 {
		t.Errorf("document = %+v", d)
	}
}

func TestRotationSeqIncrementsAndPendingIsOrdered(t *testing.T) {
	ctx := context.Background()
	s := newRotationService(t)
	start := s.CurrentKeySeq(ctx)

	var last int64
	for i := 0; i < 3; i++ {
		res, err := s.RotateSigningKey(ctx, "test", "rotation", i == 2)
		if err != nil {
			t.Fatal(err)
		}
		if res.Seq != start+int64(i)+1 {
			t.Fatalf("rotation %d seq = %d, want %d", i, res.Seq, start+int64(i)+1)
		}
		last = res.Seq
	}
	if got := s.CurrentKeySeq(ctx); got != last {
		t.Fatalf("CurrentKeySeq = %d, want %d", got, last)
	}
	docs, err := s.PendingRotations(ctx, start)
	if err != nil || len(docs) != 3 {
		t.Fatalf("pending = %d, err %v", len(docs), err)
	}
	for i, d := range docs {
		if got := decodeRotation(t, d).Seq; got != start+int64(i)+1 {
			t.Errorf("doc %d has seq %d", i, got)
		}
	}
	if rest, _ := s.PendingRotations(ctx, last); len(rest) != 0 {
		t.Errorf("a device at the current seq was sent %d documents", len(rest))
	}
	// The third rotation revoked the key that signed it.
	if revoked := decodeRotation(t, docs[2]).RevokeKeyIDs; len(revoked) != 1 || revoked[0] != docs[2].SignerKeyID {
		t.Errorf("revoke-old document revoked %v, signer %s", revoked, docs[2].SignerKeyID)
	}
}

func TestRotationRequiresAReason(t *testing.T) {
	s := newRotationService(t)
	if _, err := s.RotateSigningKey(context.Background(), "test", "   ", false); err == nil {
		t.Fatal("a rotation without a reason was accepted")
	}
}

func TestConcurrentRotationsSerialise(t *testing.T) {
	ctx := context.Background()
	s := newRotationService(t)
	start := s.CurrentKeySeq(ctx)

	const n = 4
	var wg sync.WaitGroup
	seqs := make(chan int64, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.RotateSigningKey(ctx, "test", "concurrent", false)
			if err != nil {
				t.Errorf("rotate: %v", err)
				return
			}
			seqs <- res.Seq
		}()
	}
	wg.Wait()
	close(seqs)

	seen := map[int64]bool{}
	for q := range seqs {
		if seen[q] {
			t.Errorf("seq %d issued twice", q)
		}
		seen[q] = true
	}
	if got := s.CurrentKeySeq(ctx); got != start+n {
		t.Errorf("CurrentKeySeq = %d, want %d (gapless)", got, start+n)
	}
}

// A device enrolled after a rotation is told the current sequence, so it is
// not sent documents older than the keys it already holds.
func TestNewDeviceAtCurrentSeqIsSentNoHistory(t *testing.T) {
	ctx := context.Background()
	s := newRotationService(t)
	if _, err := s.RotateSigningKey(ctx, "test", "first", false); err != nil {
		t.Fatal(err)
	}
	cur := s.CurrentKeySeq(ctx)
	if docs, _ := s.PendingRotations(ctx, cur); len(docs) != 0 {
		t.Fatalf("an enrolled-after-rotation device (seq %d) was sent %d documents", cur, len(docs))
	}
	keys, err := s.SigningPublicKeys(ctx)
	if err != nil || len(keys) == 0 || !bytes.Equal(keys[0], s.SigningPublicKey()) {
		t.Fatalf("enrollment keys do not lead with the active key: %d keys, err %v", len(keys), err)
	}
}
