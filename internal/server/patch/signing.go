package patch

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// The deployment-wide bundle-signing key.
//
// One ed25519 key signs the manifest of every bundle the whole fleet trusts,
// so an air-gapped endpoint can verify, with only the public half, that the
// content it is about to install came from this deployment. It is a singleton
// (migration 0068: patch_signing_key, one active row where retired_at is null,
// no tenant_id, no RLS), sealed at rest under the KEK via pki.Sealer exactly as
// tenant_signing_keys are, and loaded/created with db.InSystem because it is
// deployment-wide, not a tenant's.
//
// It is deliberately distinct from the per-tenant agent-mTLS CA (tenant_cas):
// that identifies an agent to the control plane and is tenant-scoped; this one
// is a property of the deployment.

// loadOrCreateSigningKey returns the active signing key, minting and sealing a
// fresh one the first time. The partial unique index patch_signing_key_active
// makes the insert the serialisation point: if two replicas start at once, the
// second insert conflicts and it re-reads the winner.
func (s *Service) loadOrCreateSigningKey(ctx context.Context) (*pki.SigningKey, error) {
	if s.sealer == nil {
		return nil, errors.New("patch: no sealer configured")
	}

	var signer *pki.SigningKey
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// Deployment-wide singleton: patch_signing_key has no tenant_id and no
		// RLS, so this read crosses no tenant boundary -- it is the whole point
		// of using the system pool here.
		var public, sealedPrivate []byte
		err := tx.QueryRow(ctx, `
			select public, private from patch_signing_key
			where retired_at is null
			order by created_at desc
			limit 1`).Scan(&public, &sealedPrivate)
		switch {
		case err == nil:
			signer, err = pki.LoadSigningKey(ctx, public, sealedPrivate, s.sealer)
			return err
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("read signing key: %w", err)
		}

		// None yet: mint, seal, and insert the first active row.
		fresh, err := pki.NewSigningKey()
		if err != nil {
			return err
		}
		pub, sealed, err := fresh.Seal(ctx, s.sealer)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_signing_key (id, public, private)
			values ($1, $2, $3)
			on conflict do nothing`, store.NewID(), pub, sealed); err != nil {
			return fmt.Errorf("insert signing key: %w", err)
		}
		// Re-read the active row: on conflict, another replica won the race and
		// its key is the one the deployment signs with.
		var gotPub, gotSealed []byte
		if err := tx.QueryRow(ctx, `
			select public, private from patch_signing_key
			where retired_at is null
			order by created_at desc
			limit 1`).Scan(&gotPub, &gotSealed); err != nil {
			return fmt.Errorf("reread signing key: %w", err)
		}
		signer, err = pki.LoadSigningKey(ctx, gotPub, gotSealed, s.sealer)
		return err
	})
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// SignManifest signs the exact manifest bytes with the deployment signing key.
// The caller signs what it stores and transmits, never a re-serialisation.
func (s *Service) SignManifest(payload []byte) ([]byte, error) {
	if s.signer == nil {
		return nil, errors.New("patch: no signing key loaded")
	}
	return s.signer.Sign(payload), nil
}

// VerifyManifest checks a signature against the deployment signing key's public
// half. The .pmb format's own verification lives in internal/patch/manifest;
// this is the deployment-key path for content this deployment signed.
func (s *Service) VerifyManifest(payload, signature []byte) error {
	if s.signer == nil {
		return errors.New("patch: no signing key loaded")
	}
	return pki.Verify(s.signer.Public, payload, signature)
}

// SigningPublicKey returns the active public key (for distribution/pinning).
func (s *Service) SigningPublicKey() []byte {
	if s.signer == nil {
		return nil
	}
	return append([]byte(nil), s.signer.Public...)
}
