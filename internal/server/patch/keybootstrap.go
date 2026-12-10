package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Patch key bootstrap (server half; the agent half is
// internal/agent/patch/keybootstrap.go).
//
// A device that enrolled while the patch control plane was off pins no patch
// key, and a rotation must be signed by a key it already pins, so it could
// never get one without re-enrolling. When its sync says it has no key
// (SyncRequest.NoPatchKeys), the response carries the current patch signing
// public keys in a document signed by the tenant's policy-bundle key, which
// the device pinned at enrollment, bound to its tenant and device id and
// freshly issued. The agent takes it only while it pins no patch key.

// errNoBundleKey means the tenant has no active bundle signing key, so no
// device of it can verify a bootstrap.
var errNoBundleKey = errors.New("patch: tenant has no bundle signing key")

// KeyBootstrap signs a bootstrap document for one device. The rotation
// sequence is read BEFORE the keys, for the reason enrollment does: a rotation
// landing in between yields keys newer than the sequence, and the device then
// re-reads one rotation harmlessly instead of skipping the one adding the
// current key.
func (s *Service) KeyBootstrap(ctx context.Context, tenantID, deviceID uuid.UUID) (protocol.SignedPatchKeyBootstrap, int64, error) {
	if s.sealer == nil {
		return protocol.SignedPatchKeyBootstrap{}, 0, errors.New("patch: no sealer configured")
	}
	seq, err := s.currentKeySeq(ctx)
	if err != nil {
		return protocol.SignedPatchKeyBootstrap{}, 0, err
	}
	keys, err := s.SigningPublicKeys(ctx)
	if err != nil {
		return protocol.SignedPatchKeyBootstrap{}, 0, err
	}
	if len(keys) == 0 {
		return protocol.SignedPatchKeyBootstrap{}, 0, errors.New("patch: no patch signing key to deliver")
	}
	// The tenant's ACTIVE bundle key, never a new one: a device can only
	// verify under the key it pinned, and generating a key here would not be
	// that key.
	rec, err := s.db.ActiveSigningKey(ctx, tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return protocol.SignedPatchKeyBootstrap{}, 0, errNoBundleKey
	}
	if err != nil {
		return protocol.SignedPatchKeyBootstrap{}, 0, fmt.Errorf("patch: read bundle signing key: %w", err)
	}
	signer, err := pki.LoadSigningKey(ctx, rec.PublicKey, rec.PrivateKey, s.sealer)
	if err != nil {
		return protocol.SignedPatchKeyBootstrap{}, 0, fmt.Errorf("patch: load bundle signing key: %w", err)
	}
	raw, err := json.Marshal(protocol.PatchKeyBootstrap{
		V: protocol.PatchKeyBootstrapVersion, Purpose: protocol.PatchKeyBootstrapPurpose,
		TenantID: tenantID.String(), DeviceID: deviceID.String(),
		Seq: seq, IssuedAt: s.now().UTC(), Keys: keys,
	})
	if err != nil {
		return protocol.SignedPatchKeyBootstrap{}, 0, fmt.Errorf("patch: marshal key bootstrap: %w", err)
	}
	return protocol.SignedPatchKeyBootstrap{
		Doc: raw, Signature: signer.Sign(protocol.PatchKeyBootstrapSignedBytes(raw)),
	}, seq, nil
}
