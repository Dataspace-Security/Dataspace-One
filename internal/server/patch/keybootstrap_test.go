package patch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// bootFixture is a patch service with a sealer (so it has a patch signing
// key), one tenant and one enrolled device.
type bootFixture struct {
	s      *Service
	env    *storetest.Env
	tenant uuid.UUID
	device uuid.UUID
}

func newBootFixture(t *testing.T) *bootFixture {
	t.Helper()
	env := storetest.Start(t)
	sealer, err := pki.NewAESSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(env.DB, nil, sealer, Options{})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	f := &bootFixture{s: s, env: env, tenant: env.NewTenant(t, "boot-"+uuid.NewString()[:8]).ID, device: uuid.New()}
	err = s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into devices (id, tenant_id, machine_id, hostname, os) values ($1, $2, $3, 'host', 'windows')`,
			f.device, f.tenant, "m-"+f.device.String())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// bundleKey returns the tenant's active bundle signing public key, creating
// one sealed under the service's sealer when there is none.
func (f *bootFixture) bundleKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	ctx := context.Background()
	rec, err := f.s.db.ActiveSigningKey(ctx, f.tenant)
	if err == nil {
		return ed25519.PublicKey(rec.PublicKey)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	k, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, sealed, err := k.Seal(ctx, f.s.sealer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.InsertSigningKey(ctx, store.SigningKeyRecord{TenantID: f.tenant, PublicKey: pub, PrivateKey: sealed}); err != nil {
		t.Fatal(err)
	}
	return ed25519.PublicKey(pub)
}

func TestSyncSendsKeyBootstrapOnlyToKeylessDevices(t *testing.T) {
	ctx := context.Background()
	f := newBootFixture(t)
	bundlePub := f.bundleKey(t)

	resp, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.KeyBootstrap != nil {
		t.Fatal("a device that pins patch keys was sent a bootstrap")
	}

	before := time.Now().UTC()
	resp, err = f.s.Sync(ctx, f.tenant, f.device, SyncRequest{OS: "windows", NoPatchKeys: true})
	if err != nil {
		t.Fatal(err)
	}
	b := resp.KeyBootstrap
	if b == nil {
		t.Fatal("a keyless device was sent no bootstrap")
	}
	if !ed25519.Verify(bundlePub, protocol.PatchKeyBootstrapSignedBytes(b.Doc), b.Signature) {
		t.Fatal("the bootstrap does not verify under the tenant's bundle key")
	}
	if ed25519.Verify(ed25519.PublicKey(f.s.SigningPublicKey()), protocol.PatchKeyBootstrapSignedBytes(b.Doc), b.Signature) {
		t.Fatal("the bootstrap is signed by the patch key, not the bundle key")
	}
	var doc protocol.PatchKeyBootstrap
	if err := json.Unmarshal(b.Doc, &doc); err != nil {
		t.Fatal(err)
	}
	keys, err := f.s.SigningPublicKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if doc.V != protocol.PatchKeyBootstrapVersion || doc.Purpose != protocol.PatchKeyBootstrapPurpose ||
		doc.TenantID != f.tenant.String() || doc.DeviceID != f.device.String() ||
		doc.Seq != f.s.CurrentKeySeq(ctx) || doc.IssuedAt.Before(before.Add(-time.Second)) {
		t.Fatalf("document = %+v", doc)
	}
	if len(doc.Keys) != len(keys) || len(keys) == 0 || !bytes.Equal(doc.Keys[0], keys[0]) {
		t.Fatalf("document keys = %d, want the %d current keys", len(doc.Keys), len(keys))
	}
	// Rotations start after the sequence the bootstrapped keys reflect.
	for _, r := range resp.KeyRotations {
		var rd protocol.PatchKeyRotation
		if err := json.Unmarshal(r.Doc, &rd); err != nil {
			t.Fatal(err)
		}
		if rd.Seq <= doc.Seq {
			t.Errorf("rotation %d sent with a bootstrap at seq %d", rd.Seq, doc.Seq)
		}
	}
}

func TestSyncNoBootstrapWithoutABundleKey(t *testing.T) {
	ctx := context.Background()
	f := newBootFixture(t)
	if _, err := f.s.db.ActiveSigningKey(ctx, f.tenant); err == nil {
		t.Skip("the tenant fixture already has a bundle signing key")
	}
	resp, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{OS: "windows", NoPatchKeys: true})
	if err != nil {
		t.Fatalf("sync failed for a tenant without a bundle key: %v", err)
	}
	if resp.KeyBootstrap != nil {
		t.Fatal("a bootstrap was sent with no bundle key to sign it")
	}
	if _, err := f.s.db.ActiveSigningKey(ctx, f.tenant); err == nil {
		t.Fatal("the bootstrap path created a bundle signing key")
	}
}
