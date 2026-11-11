package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func rotDoc(seq int64, add []ed25519.PublicKey, revoke ...string) protocol.PatchKeyRotation {
	d := protocol.PatchKeyRotation{
		V: protocol.PatchKeyRotationVersion, Seq: seq,
		IssuedAt: tkNow.Add(-time.Minute), NotAfter: tkNow.Add(time.Hour),
		RevokeKeyIDs: revoke, Reason: "test",
	}
	for _, k := range add {
		d.AddKeys = append(d.AddKeys, []byte(k))
	}
	return d
}

func signRotation(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, d protocol.PatchKeyRotation) protocol.SignedPatchKeyRotation {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SignedPatchKeyRotation{
		Doc:         raw,
		Signature:   ed25519.Sign(priv, protocol.PatchKeyRotationSignedBytes(raw)),
		SignerKeyID: manifest.KeyID(pub),
	}
}

func TestApplyRotationAddsKey(t *testing.T) {
	oldPub, oldPriv := newTicketKey(t)
	newPub, _ := newTicketKey(t)
	s := signRotation(t, oldPriv, oldPub, rotDoc(1, []ed25519.PublicKey{newPub}))
	next, seq, err := ApplyRotation([]ed25519.PublicKey{oldPub}, 0, s, tkNow)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 1 || len(next) != 2 || !next[0].Equal(oldPub) || !next[1].Equal(newPub) {
		t.Fatalf("seq=%d next=%d keys", seq, len(next))
	}
}

func TestApplyRotationRejections(t *testing.T) {
	oldPub, oldPriv := newTicketKey(t)
	newPub, newPriv := newTicketKey(t)
	cur := []ed25519.PublicKey{oldPub}
	good := rotDoc(1, []ed25519.PublicKey{newPub})

	flipped := signRotation(t, oldPriv, oldPub, good)
	flipped.Doc = append([]byte(nil), flipped.Doc...)
	flipped.Doc[len(flipped.Doc)/2] ^= 0x01

	rawDoc, _ := json.Marshal(good)
	noContext := protocol.SignedPatchKeyRotation{Doc: rawDoc, Signature: ed25519.Sign(oldPriv, rawDoc), SignerKeyID: manifest.KeyID(oldPub)}

	expired := rotDoc(1, []ed25519.PublicKey{newPub})
	expired.NotAfter = tkNow.Add(-time.Minute)
	future := rotDoc(1, []ed25519.PublicKey{newPub})
	future.IssuedAt = tkNow.Add(time.Hour)

	cases := []struct {
		name    string
		cur     []ed25519.PublicKey
		last    int64
		s       protocol.SignedPatchKeyRotation
		wantErr error
	}{
		{"unpinned signer", cur, 0, signRotation(t, newPriv, newPub, good), ErrRotationSignature},
		{"flipped bit in doc", cur, 0, flipped, ErrRotationSignature},
		{"ticket-style signature without context", cur, 0, noContext, ErrRotationSignature},
		{"no pinned key", nil, 0, signRotation(t, oldPriv, oldPub, good), ErrNoPinnedKey},
		{"replayed seq", cur, 1, signRotation(t, oldPriv, oldPub, good), ErrRotationSeq},
		{"skipped seq", cur, 0, signRotation(t, oldPriv, oldPub, rotDoc(2, []ed25519.PublicKey{newPub})), ErrRotationSeq},
		{"revoking every key", cur, 0, signRotation(t, oldPriv, oldPub, rotDoc(1, nil, manifest.KeyID(oldPub))), ErrRotationKeys},
		{"expired", cur, 0, signRotation(t, oldPriv, oldPub, expired), ErrRotationExpired},
		{"issued in the future", cur, 0, signRotation(t, oldPriv, oldPub, future), ErrRotationExpired},
		{"wrong-length add", cur, 0, func() protocol.SignedPatchKeyRotation {
			d := rotDoc(1, nil)
			d.AddKeys = [][]byte{{1, 2, 3}}
			return signRotation(t, oldPriv, oldPub, d)
		}(), ErrRotationKeys},
		{"unknown field", cur, 0, func() protocol.SignedPatchKeyRotation {
			raw := []byte(`{"v":1,"seq":1,"issued_at":"2025-03-01T11:59:00Z","not_after":"2025-03-01T13:00:00Z","add_keys":[],"revoke_key_ids":[],"reason":"x","extra":1}`)
			return protocol.SignedPatchKeyRotation{Doc: raw, Signature: ed25519.Sign(oldPriv, protocol.PatchKeyRotationSignedBytes(raw)), SignerKeyID: manifest.KeyID(oldPub)}
		}(), ErrRotationMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			next, seq, err := ApplyRotation(c.cur, c.last, c.s, tkNow)
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("err = %v, want %v", err, c.wantErr)
			}
			if !errors.Is(err, ErrUnverifiedPatch) {
				t.Errorf("error does not wrap ErrUnverifiedPatch: %v", err)
			}
			if next != nil || seq != c.last {
				t.Errorf("a rejected rotation returned keys or moved the sequence")
			}
		})
	}
}

func TestTicketVerifiesAfterRotation(t *testing.T) {
	oldPub, oldPriv := newTicketKey(t)
	newPub, newPriv := newTicketKey(t)

	ring := NewKeyRing([]ed25519.PublicKey{oldPub})
	tr := goodTrust(oldPub)
	tr.Keys, tr.Ring = nil, ring

	// Revoke the old key, add the new one.
	s := signRotation(t, oldPriv, oldPub, rotDoc(1, []ed25519.PublicKey{newPub}, manifest.KeyID(oldPub)))
	next, _, err := ApplyRotation(ring.Snapshot(), 0, s, tkNow)
	if err != nil {
		t.Fatal(err)
	}
	ring.Set(next)

	if _, _, err := tr.VerifyTicket(signTicket(t, newPriv, baseTicket(newPub))); err != nil {
		t.Errorf("ticket signed by the new key: %v", err)
	}
	if _, _, err := tr.VerifyTicket(signTicket(t, oldPriv, baseTicket(oldPub))); !errors.Is(err, ErrBadSignature) {
		t.Errorf("ticket signed by a revoked key: err = %v, want ErrBadSignature", err)
	}
}

func TestKeyRingConcurrent(t *testing.T) {
	pub, _ := newTicketKey(t)
	r := NewKeyRing([]ed25519.PublicKey{pub})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if len(r.Snapshot()) == 0 {
					t.Error("empty snapshot")
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				r.Set([]ed25519.PublicKey{pub})
			}
		}()
	}
	wg.Wait()
}

// tpKeyStore is an in-memory KeyStore over a KeyRing.
type tpKeyStore struct {
	mu   sync.Mutex
	ring *KeyRing
	seq  int64
	now  time.Time
}

func (k *tpKeyStore) Seq() int64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.seq
}

func (k *tpKeyStore) Rotate(s protocol.SignedPatchKeyRotation) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	next, seq, err := ApplyRotation(k.ring.Snapshot(), k.seq, s, k.now)
	if err != nil {
		return err
	}
	k.ring.Set(next)
	k.seq = seq
	return nil
}

func TestSyncAppliesRotationThenAcceptsNewKeyTicket(t *testing.T) {
	var ks *tpKeyStore
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Prompter = nil
		ks = &tpKeyStore{ring: NewKeyRing(o.Trust.Keys), now: tkNow}
		o.Trust.Ring = ks.ring
		o.Keys = ks
	})
	name := e.stage(nil)

	newPub, newPriv := newTicketKey(t)
	rot := signRotation(t, e.priv, e.pub, rotDoc(1, []ed25519.PublicKey{newPub}))
	reissued := tpTicketFor(newPub, "d-1", e.payload)
	reissued.TicketID = "t-new"
	e.api.resp = protocol.PatchSyncResponse{
		KeyRotations: []protocol.SignedPatchKeyRotation{rot},
		Tickets:      []protocol.SignedPatchTicket{signTicket(t, newPriv, reissued)},
	}
	e.m.cycle(context.Background())

	if ks.Seq() != 1 {
		t.Fatalf("seq = %d, want 1", ks.Seq())
	}
	tk, _, err := e.m.opt.Trust.VerifyTicket(e.item(name).Signed)
	if err != nil {
		t.Fatal(err)
	}
	if tk.TicketID != "t-new" {
		t.Errorf("ticket = %s, want t-new (re-issued under the rotated key)", tk.TicketID)
	}
	// The next sync reports the applied sequence.
	e.m.Wake()
	e.m.sync(context.Background(), e.clk.Now())
	log := e.api.syncLog()
	if got := log[len(log)-1].KeyRotationSeq; got != 1 {
		t.Errorf("KeyRotationSeq reported = %d, want 1", got)
	}
}

func TestSyncBadRotationKeepsKeysAndContinues(t *testing.T) {
	var ks *tpKeyStore
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Prompter = nil
		ks = &tpKeyStore{ring: NewKeyRing(o.Trust.Keys), now: tkNow}
		o.Trust.Ring = ks.ring
		o.Keys = ks
	})
	name := e.stage(nil)

	otherPub, otherPriv := newTicketKey(t)
	forged := signRotation(t, otherPriv, otherPub, rotDoc(1, []ed25519.PublicKey{otherPub}))
	good := e.signed(func(tk *protocol.PatchTicket) { tk.TicketID = "t-2" })
	e.api.resp = protocol.PatchSyncResponse{
		KeyRotations: []protocol.SignedPatchKeyRotation{forged},
		Tickets:      []protocol.SignedPatchTicket{good},
	}
	e.m.cycle(context.Background())

	if ks.Seq() != 0 || len(ks.ring.Snapshot()) != 1 {
		t.Fatalf("keys changed by a forged rotation: seq=%d keys=%d", ks.Seq(), len(ks.ring.Snapshot()))
	}
	tk, _, err := e.m.opt.Trust.VerifyTicket(e.item(name).Signed)
	if err != nil {
		t.Fatal(err)
	}
	if tk.TicketID != "t-2" {
		t.Errorf("sync did not continue after a bad rotation: ticket = %s", tk.TicketID)
	}
}
