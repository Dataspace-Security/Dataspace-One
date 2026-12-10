package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func bootDoc(seq int64, keys ...ed25519.PublicKey) protocol.PatchKeyBootstrap {
	d := protocol.PatchKeyBootstrap{
		V: protocol.PatchKeyBootstrapVersion, Purpose: protocol.PatchKeyBootstrapPurpose,
		TenantID: tkTenant, DeviceID: tkDevice, Seq: seq, IssuedAt: tkNow.Add(-time.Minute),
	}
	for _, k := range keys {
		d.Keys = append(d.Keys, []byte(k))
	}
	return d
}

func signBootstrap(t *testing.T, priv ed25519.PrivateKey, d protocol.PatchKeyBootstrap) protocol.SignedPatchKeyBootstrap {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SignedPatchKeyBootstrap{Doc: raw, Signature: ed25519.Sign(priv, protocol.PatchKeyBootstrapSignedBytes(raw))}
}

func TestApplyBootstrapPinsKeysAndTicketVerifies(t *testing.T) {
	bundlePub, bundlePriv := newTicketKey(t)
	patchPub, patchPriv := newTicketKey(t)
	anchor := BootstrapAnchor{BundleKey: bundlePub, TenantID: tkTenant, DeviceID: tkDevice}

	next, seq, err := ApplyBootstrap(nil, 0, anchor, signBootstrap(t, bundlePriv, bootDoc(3, patchPub)), tkNow)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 3 || len(next) != 1 || !next[0].Equal(patchPub) {
		t.Fatalf("seq=%d keys=%d", seq, len(next))
	}

	ring := NewKeyRing(nil)
	tr := goodTrust(patchPub)
	tr.Keys, tr.Ring = nil, ring
	if _, _, err := tr.VerifyTicket(signTicket(t, patchPriv, baseTicket(patchPub))); err == nil {
		t.Fatal("a keyless device accepted a ticket")
	}
	ring.Set(next)
	if _, _, err := tr.VerifyTicket(signTicket(t, patchPriv, baseTicket(patchPub))); err != nil {
		t.Fatalf("ticket signed by the bootstrapped key: %v", err)
	}
}

func TestApplyBootstrapRejections(t *testing.T) {
	bundlePub, bundlePriv := newTicketKey(t)
	otherPub, otherPriv := newTicketKey(t)
	patchPub, _ := newTicketKey(t)
	anchor := BootstrapAnchor{BundleKey: bundlePub, TenantID: tkTenant, DeviceID: tkDevice}
	good := func(mut func(*protocol.PatchKeyBootstrap)) protocol.SignedPatchKeyBootstrap {
		d := bootDoc(1, patchPub)
		if mut != nil {
			mut(&d)
		}
		return signBootstrap(t, bundlePriv, d)
	}
	noPrefix := good(nil)
	noPrefix.Signature = ed25519.Sign(bundlePriv, noPrefix.Doc)

	cases := []struct {
		name    string
		current []ed25519.PublicKey
		lastSeq int64
		anchor  BootstrapAnchor
		doc     protocol.SignedPatchKeyBootstrap
		want    error
	}{
		{"signed by another key", nil, 0, anchor, signBootstrap(t, otherPriv, bootDoc(1, patchPub)), ErrBootstrapSignature},
		{"signed by the patch key itself", nil, 0, anchor, signBootstrap(t, otherPriv, bootDoc(1, otherPub)), ErrBootstrapSignature},
		{"signature without the context prefix", nil, 0, anchor, noPrefix, ErrBootstrapSignature},
		{"no pinned bundle key", nil, 0, BootstrapAnchor{TenantID: tkTenant, DeviceID: tkDevice}, good(nil), ErrBootstrapSignature},
		{"another device", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.DeviceID = "00000000-0000-0000-0000-000000000099" }), ErrBootstrapBinding},
		{"another tenant", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.TenantID = "00000000-0000-0000-0000-000000000099" }), ErrBootstrapBinding},
		{"stale", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.IssuedAt = tkNow.Add(-25 * time.Hour) }), ErrBootstrapStale},
		{"from the future", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.IssuedAt = tkNow.Add(time.Hour) }), ErrBootstrapStale},
		{"no issue time", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.IssuedAt = time.Time{} }), ErrBootstrapStale},
		{"already pinned", []ed25519.PublicKey{otherPub}, 0, anchor, good(nil), ErrBootstrapPinned},
		{"wrong purpose", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.Purpose = "bundle" }), ErrBootstrapMalformed},
		{"wrong version", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.V = 2 }), ErrBootstrapMalformed},
		{"sequence backwards", nil, 5, anchor, good(nil), ErrBootstrapMalformed},
		{"no keys", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.Keys = nil }), ErrBootstrapKeys},
		{"short key", nil, 0, anchor, good(func(d *protocol.PatchKeyBootstrap) { d.Keys = [][]byte{{1, 2, 3}} }), ErrBootstrapKeys},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			next, seq, err := ApplyBootstrap(c.current, c.lastSeq, c.anchor, c.doc, tkNow)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if !errors.Is(err, ErrUnverifiedPatch) {
				t.Errorf("err does not wrap ErrUnverifiedPatch: %v", err)
			}
			if next != nil || seq != c.lastSeq {
				t.Errorf("a refused bootstrap returned keys=%d seq=%d", len(next), seq)
			}
		})
	}
}

// tpBootStore is an in-memory KeyStore that also takes a bootstrap.
type tpBootStore struct {
	tpKeyStore
	anchor BootstrapAnchor
}

func (k *tpBootStore) NeedsBootstrap() bool { return len(k.ring.Snapshot()) == 0 }

func (k *tpBootStore) Bootstrap(s protocol.SignedPatchKeyBootstrap) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	next, seq, err := ApplyBootstrap(k.ring.Snapshot(), k.seq, k.anchor, s, k.now)
	if err != nil {
		return err
	}
	k.ring.Set(next)
	k.seq = seq
	return nil
}

func TestSyncBootstrapsKeylessDeviceThenAcceptsTicket(t *testing.T) {
	bundlePub, bundlePriv := newTicketKey(t)
	var ks *tpBootStore
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Prompter = nil
		ks = &tpBootStore{
			tpKeyStore: tpKeyStore{ring: NewKeyRing(nil), now: tkNow},
			anchor:     BootstrapAnchor{BundleKey: bundlePub, TenantID: tkTenant, DeviceID: tkDevice},
		}
		o.Trust.Keys, o.Trust.Ring = nil, ks.ring
		o.Keys = ks
	})

	e.api.resp = protocol.PatchSyncResponse{
		KeyBootstrap: func() *protocol.SignedPatchKeyBootstrap {
			b := signBootstrap(t, bundlePriv, bootDoc(2, e.pub))
			return &b
		}(),
	}
	e.m.sync(context.Background(), e.clk.Now())
	log := e.api.syncLog()
	if !log[0].NoPatchKeys {
		t.Fatal("a keyless device did not ask for a bootstrap")
	}
	if ks.Seq() != 2 || len(ks.ring.Snapshot()) != 1 {
		t.Fatalf("bootstrap not applied: seq=%d keys=%d", ks.Seq(), len(ks.ring.Snapshot()))
	}
	if _, _, err := e.m.opt.Trust.VerifyTicket(e.signed(nil)); err != nil {
		t.Fatalf("ticket after bootstrap: %v", err)
	}

	// Pinned now: it no longer asks, and a second bootstrap is refused.
	otherPub, _ := newTicketKey(t)
	again := signBootstrap(t, bundlePriv, bootDoc(2, otherPub))
	e.api.resp = protocol.PatchSyncResponse{KeyBootstrap: &again}
	e.m.sync(context.Background(), e.clk.Now())
	log = e.api.syncLog()
	last := log[len(log)-1]
	if last.NoPatchKeys || last.KeyRotationSeq != 2 {
		t.Errorf("after bootstrap the sync sent NoPatchKeys=%v seq=%d", last.NoPatchKeys, last.KeyRotationSeq)
	}
	if keys := ks.ring.Snapshot(); len(keys) != 1 || !keys[0].Equal(e.pub) {
		t.Error("a second bootstrap changed the pinned keys")
	}
}
