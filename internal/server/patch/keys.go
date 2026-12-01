package patch

// Trusted patch-bundle signing keys (patch_trusted_keys, 0080), per tenant.
// Intake accepts a bundle only when its manifest key_id names an active key
// here (or one supplied in IntakeOptions.TrustedKeys) that may sign for the
// manifest's source. An admin registers and retires keys.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TrustedKey is one registered bundle-signing public key.
type TrustedKey struct {
	KeyID     string     `json:"key_id"`
	PublicKey string     `json:"public_key"`
	Sources   []string   `json:"sources"`
	Status    string     `json:"status"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	RetiredAt *time.Time `json:"retired_at,omitempty"`
}

// IntakeKey is a trusted key supplied by the caller of IntakeFile rather than
// registered in the tenant's table.
type IntakeKey struct {
	Pub ed25519.PublicKey
	// Sources the key may sign for; empty or "*" means any.
	Sources []string
}

// maxKeySources bounds the source list of one key.
const maxKeySources = 100

// sourceRe is the manifest source charset (manifest idRe).
var sourceRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

const trustedKeyCols = `key_id, public_key, sources, status, created_by, created_at, retired_at`

func scanTrustedKey(sc interface{ Scan(...any) error }) (TrustedKey, error) {
	var k TrustedKey
	var src string
	if err := sc.Scan(&k.KeyID, &k.PublicKey, &src, &k.Status, &k.CreatedBy, &k.CreatedAt, &k.RetiredAt); err != nil {
		return TrustedKey{}, err
	}
	if err := json.Unmarshal([]byte(src), &k.Sources); err != nil || len(k.Sources) == 0 {
		k.Sources = []string{"*"}
	}
	return k, nil
}

// RegisterTrustedKey records a bundle-signing public key (PEM or base64
// Ed25519, as dssonectl patch keygen writes it) for the tenant.
func (s *Service) RegisterTrustedKey(ctx context.Context, tenantID uuid.UUID, actor, publicKey string, sources []string) (TrustedKey, error) {
	pub, err := manifest.ParsePublic(publicKey)
	if err != nil {
		return TrustedKey{}, errf(ErrInvalid, "%v", err)
	}
	if len(sources) == 0 {
		sources = []string{"*"}
	}
	if len(sources) > maxKeySources {
		return TrustedKey{}, errf(ErrInvalid, "at most %d sources", maxKeySources)
	}
	for _, src := range sources {
		if src != "*" && !sourceRe.MatchString(src) {
			return TrustedKey{}, errf(ErrInvalid, "source %q invalid", src)
		}
	}
	keyID := manifest.KeyID(pub)
	var out TrustedKey
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into patch_trusted_keys (tenant_id, key_id, public_key, sources, status, created_by, created_at)
			values ($1, $2, $3, $4, 'active', $5, $6)
			on conflict (tenant_id, key_id) do nothing`,
			tenantID, keyID, string(manifest.EncodePublic(pub)), mustJSON(sources), actor, s.now().UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrConflict, "key %s is already registered", keyID)
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch_key.registered", ObjectType: "patch_key", ObjectID: keyID,
			Details: map[string]any{"key_id": keyID, "sources": sources}}); err != nil {
			return err
		}
		out, err = scanTrustedKey(tx.QueryRow(ctx, `select `+trustedKeyCols+` from patch_trusted_keys where key_id = $1`, keyID))
		return err
	})
	return out, err
}

// ListTrustedKeys returns the tenant's registered keys, newest first.
func (s *Service) ListTrustedKeys(ctx context.Context, tenantID uuid.UUID) ([]TrustedKey, error) {
	out := []TrustedKey{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, `select `+trustedKeyCols+` from patch_trusted_keys order by created_at desc, key_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			k, err := scanTrustedKey(rows)
			if err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// RetireTrustedKey stops a key from signing new bundles. Packages it already
// delivered are unaffected (revoke them separately if the key is compromised).
func (s *Service) RetireTrustedKey(ctx context.Context, tenantID uuid.UUID, actor, keyID, reason string) (TrustedKey, error) {
	if err := requireReason(reason); err != nil {
		return TrustedKey{}, err
	}
	var out TrustedKey
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		k, err := scanTrustedKey(tx.QueryRow(ctx, `select `+trustedKeyCols+` from patch_trusted_keys where key_id = $1`, keyID))
		if noRows(err) {
			return errf(ErrNotFound, "key %s", keyID)
		}
		if err != nil {
			return err
		}
		if k.Status != "active" {
			return errf(ErrConflict, "key %s is %s", keyID, k.Status)
		}
		if _, err := tx.Exec(ctx, `update patch_trusted_keys set status = 'retired', retired_at = $2 where key_id = $1`, keyID, s.now().UTC()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch_key.retired", ObjectType: "patch_key", ObjectID: keyID,
			Details: map[string]any{"key_id": keyID, "reason": reason}}); err != nil {
			return err
		}
		out, err = scanTrustedKey(tx.QueryRow(ctx, `select `+trustedKeyCols+` from patch_trusted_keys where key_id = $1`, keyID))
		return err
	})
	if err == nil && strings.Contains(strings.ToLower(reason), "compromis") {
		s.emitAlert(ctx, tenantID, "patch.compromised_key", "Patch signing key retired as compromised",
			fmt.Sprintf("Trusted signing key %s was retired: %s", keyID, reason),
			"/patches/imports")
	}
	return out, err
}

// intakeKey is the resolved key intake verifies a manifest with.
type intakeKey struct {
	pub     ed25519.PublicKey
	sources []string
	retired bool
}

// lookupIntakeKey finds keyID among the caller-supplied keys, then the
// tenant's registered keys.
func (s *Service) lookupIntakeKey(ctx context.Context, tenantID uuid.UUID, keyID string, extra []IntakeKey) (intakeKey, bool, error) {
	for _, k := range extra {
		if len(k.Pub) == ed25519.PublicKeySize && manifest.KeyID(k.Pub) == keyID {
			return intakeKey{pub: k.Pub, sources: k.Sources}, true, nil
		}
	}
	var (
		k     TrustedKey
		found bool
	)
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		k, err = scanTrustedKey(tx.QueryRow(ctx, `select `+trustedKeyCols+` from patch_trusted_keys where key_id = $1`, keyID))
		if noRows(err) {
			found = false
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil || !found {
		return intakeKey{}, false, err
	}
	pub, err := manifest.ParsePublic(k.PublicKey)
	if err != nil {
		return intakeKey{}, false, err
	}
	return intakeKey{pub: pub, sources: k.Sources, retired: k.Status != "active"}, true, nil
}

// allows reports whether the key may sign for source.
func (k intakeKey) allows(source string) bool {
	if len(k.sources) == 0 {
		return true
	}
	for _, s := range k.sources {
		if s == "*" || s == source {
			return true
		}
	}
	return false
}
