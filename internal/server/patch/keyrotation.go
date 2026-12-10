package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// Patch signing key rotation (server half).
//
// RotateSigningKey mints a new sealed signing key, retires the old one, and
// records a rotation document signed by the OLD key, so devices that pin only
// the old key accept it (the agent verifies it against its pinned keys, in
// sequence; see internal/agent/patch/keyrotation.go). patch_key_rotations is
// deployment-wide and append-only (migration 0085).

const (
	// maxRotationsPerSync bounds how many documents one sync response carries.
	maxRotationsPerSync = 8
	// rotationDocLife is how long a document may still be applied by a device.
	rotationDocLife = 365 * 24 * time.Hour
	// rotationLockKey is the advisory-lock key serialising rotations.
	rotationLockKey = "dssone.patch_key_rotation"
)

// RotationResult describes a completed rotation.
type RotationResult struct {
	Seq      int64
	NewKeyID string
	OldKeyID string
	// Revoked reports whether devices were told to stop trusting the old key.
	Revoked bool
}

// RotateSigningKey rotates the deployment patch signing key. reason is
// required. With revokeOld, the document tells devices to drop the old key and
// the key is also withheld from newly enrolled devices; use it only to
// decommission a key whose private half is not believed compromised (a
// rotation chains from a trusted key and cannot recover from key theft).
//
// Everything happens in one system transaction under a transaction-level
// advisory lock, so two concurrent rotations serialise. The in-memory signer is
// swapped only after commit; other replicas keep signing with the retired key
// until restarted, which devices still accept because they keep it pinned.
func (s *Service) RotateSigningKey(ctx context.Context, actor, reason string, revokeOld bool) (RotationResult, error) {
	if s.sealer == nil {
		return RotationResult{}, errors.New("patch: no sealer configured")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return RotationResult{}, errf(ErrInvalid, "a reason is required")
	}
	if len(reason) > 500 {
		return RotationResult{}, errf(ErrInvalid, "reason is too long")
	}

	var (
		res       RotationResult
		newSigner *pki.SigningKey
	)
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		res, newSigner = RotationResult{}, nil
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, rotationLockKey); err != nil {
			return fmt.Errorf("rotation lock: %w", err)
		}

		var oldPub, oldSealed []byte
		err := tx.QueryRow(ctx, `
			select public, private from patch_signing_key
			where retired_at is null
			order by created_at desc
			limit 1`).Scan(&oldPub, &oldSealed)
		if err != nil {
			return fmt.Errorf("read active signing key: %w", err)
		}
		oldSigner, err := pki.LoadSigningKey(ctx, oldPub, oldSealed, s.sealer)
		if err != nil {
			return err
		}

		fresh, err := pki.NewSigningKey()
		if err != nil {
			return err
		}
		newPub, newSealed, err := fresh.Seal(ctx, s.sealer)
		if err != nil {
			return err
		}

		now := s.now().UTC()
		// A revoked key is also pushed outside the enrollment window
		// (SigningPublicKeys) so a device enrolled afterwards does not pin it.
		retiredAt := now
		if revokeOld {
			retiredAt = now.Add(-maxTicketLife - time.Second)
		}
		if _, err := tx.Exec(ctx, `update patch_signing_key set retired_at = $1 where retired_at is null`, retiredAt); err != nil {
			return fmt.Errorf("retire signing key: %w", err)
		}
		if _, err := tx.Exec(ctx, `insert into patch_signing_key (id, public, private) values ($1, $2, $3)`,
			store.NewID(), newPub, newSealed); err != nil {
			return fmt.Errorf("insert signing key: %w", err)
		}

		var seq int64
		if err := tx.QueryRow(ctx, `select coalesce(max(seq), 0) + 1 from patch_key_rotations`).Scan(&seq); err != nil {
			return fmt.Errorf("next rotation seq: %w", err)
		}
		oldID, newID := manifest.KeyID(oldSigner.Public), manifest.KeyID(newPub)
		doc := protocol.PatchKeyRotation{
			V: protocol.PatchKeyRotationVersion, Seq: seq,
			IssuedAt: now, NotAfter: now.Add(rotationDocLife),
			AddKeys: [][]byte{newPub}, RevokeKeyIDs: []string{}, Reason: reason,
		}
		if revokeOld {
			doc.RevokeKeyIDs = []string{oldID}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return fmt.Errorf("marshal rotation: %w", err)
		}
		// Signed by the OLD key: devices pin it, and trust chains forward.
		sig := oldSigner.Sign(protocol.PatchKeyRotationSignedBytes(raw))
		if _, err := tx.Exec(ctx, `
			insert into patch_key_rotations (seq, doc, signature, signer_key_id, created_by)
			values ($1, $2, $3, $4, $5)`, seq, raw, sig, oldID, actor); err != nil {
			return fmt.Errorf("record rotation: %w", err)
		}

		res = RotationResult{Seq: seq, NewKeyID: newID, OldKeyID: oldID, Revoked: revokeOld}
		newSigner = fresh
		return nil
	})
	if err != nil {
		return RotationResult{}, err
	}

	s.signerMu.Lock()
	s.signer = newSigner
	s.signerMu.Unlock()
	return res, nil
}

// PendingRotations returns up to maxRotationsPerSync rotation documents with a
// sequence above afterSeq, in ascending order.
func (s *Service) PendingRotations(ctx context.Context, afterSeq int64) ([]protocol.SignedPatchKeyRotation, error) {
	if afterSeq < 0 {
		afterSeq = 0
	}
	var out []protocol.SignedPatchKeyRotation
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, `
			select doc, signature, signer_key_id from patch_key_rotations
			where seq > $1
			order by seq
			limit $2`, afterSeq, maxRotationsPerSync)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r protocol.SignedPatchKeyRotation
			if err := rows.Scan(&r.Doc, &r.Signature, &r.SignerKeyID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CurrentKeySeq is the sequence of the latest rotation (0 when none). A device
// enrolled now already pins the keys that rotation produced, so it is told this
// number and asks only for later documents. On a read error it returns 0.
func (s *Service) CurrentKeySeq(ctx context.Context) int64 {
	seq, err := s.currentKeySeq(ctx)
	if err != nil {
		return 0
	}
	return seq
}

func (s *Service) currentKeySeq(ctx context.Context) (int64, error) {
	var seq int64
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select coalesce(max(seq), 0) from patch_key_rotations`).Scan(&seq)
	})
	return seq, err
}
