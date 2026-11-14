package deploykey

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Rotating the deployment key.
//
// # Why this had to exist
//
// One key protects every secret the platform holds at rest, and until this
// function the product had no way to change it. A bank's key policy says annual
// rotation; PCI DSS and the RBI framework both require a defined cryptoperiod.
// The only path the product offered was -accept-kek-change, which does not
// rotate anything -- it abandons everything sealed under the old key and starts
// again. "Re-mint every tenant CA, re-enrol every endpoint, re-upload every
// dataset" is not a rotation procedure, it is an outage.
//
// # The shape of the operation
//
// Open with the old key, seal with the new, write both back with the canary in
// one transaction. Nothing is generated and nothing is discarded: the same CA
// private key, the same signing key, the same salts, wearing different
// encryption. Agents notice nothing, because nothing they hold changes.
//
// # The one thing an operator must get right
//
// The control plane has to be stopped. A running replica holds the old key in
// memory and will keep sealing new rows with it -- a tenant provisioned during
// the rotation gets a CA the new key cannot open. The rotation itself cannot
// detect that, so the runbook says stop, rotate, restart, verify, and -verify is
// there to confirm it.

// ErrSameKey is returned when the two keys are identical. Rotating to the key
// you already have is almost always a copy-paste mistake, and treating it as
// success would tell somebody their rotation happened when it did not.
var ErrSameKey = errors.New("deploykey: the new key is the same as the current one")

// RekeyResult is what the rotation moved.
type RekeyResult struct {
	Resealed       int
	SkippedRetired int
	Tenants        map[uuid.UUID]int
}

// Rekey re-seals everything from current to next.
//
// It verifies that current is the key this database is actually on before
// touching anything: rotating from a key that is not the current one would open
// nothing, and without this check the first symptom would be an error part way
// through with half the reasoning already done.
func Rekey(ctx context.Context, db *store.DB, current, next pki.Sealer, log *slog.Logger) (RekeyResult, error) {
	if log == nil {
		log = slog.Default()
	}
	if current == nil || next == nil {
		return RekeyResult{}, errors.New("deploykey: rotation needs both the current and the new key")
	}
	if sameKey(current, next) {
		return RekeyResult{}, ErrSameKey
	}

	// The database must be on `current` before anything moves. Options{} rather
	// than AcceptLoss: a rotation is not the moment to overwrite a canary that
	// disagrees with you.
	if _, err := Verify(ctx, db, current, Options{}); err != nil {
		return RekeyResult{}, fmt.Errorf("deploykey: the current key does not match this database: %w", err)
	}

	canary, err := newCanary(ctx, next)
	if err != nil {
		return RekeyResult{}, err
	}

	stored, err := db.Rekey(ctx, func(v store.SealedValue) ([]byte, error) {
		plaintext, err := current.Open(ctx, v.Sealed)
		if err != nil {
			return nil, err
		}
		return next.Seal(ctx, plaintext)
	}, canary, fingerprintOf(next))
	if err != nil {
		return RekeyResult{}, err
	}

	result := RekeyResult{
		Resealed:       stored.Resealed,
		SkippedRetired: stored.SkippedRetired,
		Tenants:        stored.Tenants,
	}

	// Audited per tenant, after the fact. The rotation is committed either way --
	// an audit write that failed must not undo a key rotation - and the question
	// "was our CA key re-encrypted, and when" is one a tenant's own auditor asks
	// of that tenant's log, not of a deployment-wide one.
	for tenantID, n := range result.Tenants {
		if _, err := db.AppendAudit(ctx, store.AuditEntry{
			TenantID:   tenantID,
			Action:     "deployment_key.rotated",
			TargetType: "tenant",
			TargetID:   tenantID.String(),
			Detail: []byte(fmt.Sprintf(
				`{"secrets_resealed":%d,"key_fingerprint":%q}`, n, Fingerprint(fingerprintOf(next)))),
		}); err != nil {
			log.Warn("could not audit the key rotation", "tenant", tenantID, "err", err)
		}
	}

	return result, nil
}

// sameKey compares fingerprints when both sealers can produce one.
//
// A KMS-backed sealer cannot, and there the answer is unknown rather than false
// -- so the check passes and the rotation proceeds. Refusing on "I cannot tell"
// would make rotation impossible for exactly the deployments most likely to have
// a rotation policy.
func sameKey(a, b pki.Sealer) bool {
	fa, fb := fingerprintOf(a), fingerprintOf(b)
	if len(fa) == 0 || len(fb) == 0 {
		return false
	}
	return Fingerprint(fa) == Fingerprint(fb)
}
