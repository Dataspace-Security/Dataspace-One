package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// --- Signing keys ---------------------------------------------------------

type SigningKeyRecord struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	PublicKey  []byte
	PrivateKey []byte // sealed
	CreatedAt  time.Time
	RetiredAt  *time.Time
}

// InsertSigningKey stores a newly generated bundle signing key. System-scoped:
// dlp_app has no SELECT on tenant_signing_keys at all.
func (db *DB) InsertSigningKey(ctx context.Context, k SigningKeyRecord) (SigningKeyRecord, error) {
	if k.ID == uuid.Nil {
		k.ID = NewID()
	}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into tenant_signing_keys (id, tenant_id, public_key, private_key)
			values ($1, $2, $3, $4)
			returning created_at`,
			k.ID, k.TenantID, k.PublicKey, k.PrivateKey,
		).Scan(&k.CreatedAt)
	})
	if err != nil {
		return SigningKeyRecord{}, fmt.Errorf("store: insert signing key: %w", err)
	}
	return k, nil
}

func (db *DB) ActiveSigningKey(ctx context.Context, tenantID uuid.UUID) (SigningKeyRecord, error) {
	var k SigningKeyRecord
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, public_key, private_key, created_at, retired_at
			from tenant_signing_keys
			where tenant_id = $1 and retired_at is null`, tenantID,
		).Scan(&k.ID, &k.TenantID, &k.PublicKey, &k.PrivateKey, &k.CreatedAt, &k.RetiredAt)
	})
	return k, err
}

// --- Bundles --------------------------------------------------------------

type Bundle struct {
	ID            uuid.UUID
	TenantID      uuid.UUID
	DeviceGroupID *uuid.UUID
	Version       int64
	Payload       []byte
	Signature     []byte
	SigningKeyID  uuid.UUID
	PolicyCount   int
	CompiledAt    time.Time

	// Manifest is what the bundle contains, recorded at publish time
	// (internal/server/bundle/manifest.go). Nil for a bundle published before
	// migration 0092; the bundle package derives it from Payload instead.
	Manifest []byte
	// Note is the publisher's reason, empty when none was given.
	Note string
	// RestoredFrom is the version whose content this bundle republished.
	RestoredFrom *int64
	// CompiledBy is who published it, and CompiledByEmail their address at
	// read time (empty for a deleted user or an API-key publish).
	CompiledBy      *uuid.UUID
	CompiledByEmail string

	// HonoursCreateIncident is the cutover marker of migration 0124: true
	// when the bundle was compiled after each policy's create_incident was
	// made to say what the policy does, so ingest may let that flag decide
	// whether a match opens an incident. False on every bundle published
	// before the upgrade, whose events keep the verdict rule.
	HonoursCreateIncident bool
}

// BundleMeta is what a publish records beside the signed payload.
type BundleMeta struct {
	Manifest     []byte
	Note         string
	RestoredFrom *int64
	// HonoursCreateIncident: see Bundle.HonoursCreateIncident.
	HonoursCreateIncident bool
}

// BuildPayload produces the bytes to store and the signature over them, for a
// version the database has just allocated.
type BuildPayload func(version int64) (payload, signature []byte, err error)

// InsertBundleFunc allocates the next tenant-wide version, asks the caller to
// build and sign a payload for exactly that version, and stores both.
//
// The callback runs inside the transaction that holds the version, which is the
// whole point: the version has to be inside the signed payload, and it is only
// known once the database has allocated it. Signing outside the transaction
// would allow a row whose signature covers a different version than the row
// claims.
//
// The counter is per tenant, not per device group, and is allocated under a
// transaction-scoped advisory lock so two concurrent publishes cannot claim the
// same number. See 0004_bundles.sql for why tenant-wide: a per-group counter
// would hand a device a lower version when it moves between groups, and the
// agent's own anti-rollback check would then refuse everything that follows.
func (db *DB) InsertBundleFunc(ctx context.Context, tenantID uuid.UUID, groupID, author *uuid.UUID,
	signingKeyID uuid.UUID, policyCount int, build BuildPayload) (Bundle, error) {
	return db.InsertBundleWithMeta(ctx, tenantID, groupID, author, signingKeyID, policyCount, BundleMeta{}, build)
}

// InsertBundleWithMeta is InsertBundleFunc that also records the bundle's
// manifest, the publisher's note and, for a restore, the version restored.
func (db *DB) InsertBundleWithMeta(ctx context.Context, tenantID uuid.UUID, groupID, author *uuid.UUID,
	signingKeyID uuid.UUID, policyCount int, meta BundleMeta, build BuildPayload) (Bundle, error) {

	b := Bundle{
		ID: NewID(), TenantID: tenantID, DeviceGroupID: groupID,
		SigningKeyID: signingKeyID, PolicyCount: policyCount,
		Manifest: meta.Manifest, Note: meta.Note, RestoredFrom: meta.RestoredFrom,
		CompiledBy: author, HonoursCreateIncident: meta.HonoursCreateIncident,
	}
	// A nil slice must reach the column as NULL ("not recorded"), never as an
	// empty JSON document.
	var manifest any
	if len(meta.Manifest) > 0 {
		manifest = string(meta.Manifest)
	}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 1))`,
			tenantID.String()); err != nil {
			return fmt.Errorf("lock bundle version: %w", err)
		}

		// No tenant predicate needed; RLS supplies it.
		if err := tx.QueryRow(ctx,
			`select coalesce(max(version), 0) + 1 from policy_bundles`).Scan(&b.Version); err != nil {
			return fmt.Errorf("allocate bundle version: %w", err)
		}

		payload, signature, err := build(b.Version)
		if err != nil {
			return err
		}
		b.Payload, b.Signature = payload, signature

		return tx.QueryRow(ctx, `
			insert into policy_bundles
			    (id, tenant_id, device_group_id, version, payload, signature,
			     signing_key_id, policy_count, compiled_by,
			     manifest, note, restored_from, honours_create_incident)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9,
			        $10::jsonb, nullif($11, ''), $12, $13)
			returning compiled_at`,
			b.ID, b.TenantID, b.DeviceGroupID, b.Version, b.Payload, b.Signature,
			b.SigningKeyID, b.PolicyCount, author,
			manifest, meta.Note, meta.RestoredFrom, meta.HonoursCreateIncident,
		).Scan(&b.CompiledAt)
	})
	if err != nil {
		return Bundle{}, fmt.Errorf("store: insert bundle: %w", err)
	}
	return b, nil
}

// LatestBundle returns the newest bundle for a device group.
//
// A device in no group gets the tenant-wide bundle, which is the row with a null
// device_group_id. `is not distinct from` matches null to null, where `=` would
// not.
func (db *DB) LatestBundle(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) (Bundle, error) {
	var b Bundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, device_group_id, version, payload, signature,
			       signing_key_id, policy_count, compiled_at
			from policy_bundles
			where device_group_id is not distinct from $1
			order by version desc
			limit 1`, groupID,
		).Scan(&b.ID, &b.TenantID, &b.DeviceGroupID, &b.Version, &b.Payload,
			&b.Signature, &b.SigningKeyID, &b.PolicyCount, &b.CompiledAt)
	})
	return b, err
}

// ListBundles returns bundle metadata without payloads, for the console.
func (db *DB) ListBundles(ctx context.Context, tenantID uuid.UUID, limit int) ([]Bundle, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []Bundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select b.id, b.tenant_id, b.device_group_id, b.version, b.signing_key_id,
			       b.policy_count, b.compiled_at, coalesce(b.note, ''), b.restored_from,
			       b.compiled_by, coalesce(u.email, '')
			from policy_bundles b
			left join users u on u.id = b.compiled_by
			order by b.version desc
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var b Bundle
			if err := rows.Scan(&b.ID, &b.TenantID, &b.DeviceGroupID, &b.Version,
				&b.SigningKeyID, &b.PolicyCount, &b.CompiledAt, &b.Note, &b.RestoredFrom,
				&b.CompiledBy, &b.CompiledByEmail); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// BundleHead identifies the newest bundle for one distribution target.
type BundleHead struct {
	TenantID      uuid.UUID
	DeviceGroupID *uuid.UUID
	Version       int64
}

// BundleHeadsSince returns every target whose newest bundle was compiled after
// a cutoff.
//
// System-scoped and cross-tenant on purpose: this feeds one poller per replica
// that wakes every waiting long-poll. The alternative -- each of fifty thousand
// held connections running its own query on a timer -- is fifty thousand
// queries per interval to report that nothing changed.
func (db *DB) BundleHeadsSince(ctx context.Context, since time.Time) ([]BundleHead, error) {
	var out []BundleHead
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct on (tenant_id, device_group_id)
			       tenant_id, device_group_id, version
			from policy_bundles
			where compiled_at > $1
			order by tenant_id, device_group_id, version desc`, since)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var h BundleHead
			if err := rows.Scan(&h.TenantID, &h.DeviceGroupID, &h.Version); err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

// --- Policies for compilation --------------------------------------------

// CompilablePolicy is one enabled policy with its current document.
type CompilablePolicy struct {
	ID       uuid.UUID
	Name     string
	Severity string
	Order    int
	Version  int
	Document []byte
	// Stage is simulate, notify or enforce (0094).
	Stage string
}

// EnabledPolicies returns the enabled policies and the exact document version
// each is currently on, which is what gets compiled into a bundle.
func (db *DB) EnabledPolicies(ctx context.Context, tenantID uuid.UUID) ([]CompilablePolicy, error) {
	var out []CompilablePolicy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select p.id, p.name, p.severity, p.eval_order, pv.version, pv.document, p.stage
			from policies p
			join policy_versions pv
			  on pv.policy_id = p.id and pv.version = p.current_version
			where p.enabled
			order by p.eval_order, p.id`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var p CompilablePolicy
			if err := rows.Scan(&p.ID, &p.Name, &p.Severity, &p.Order,
				&p.Version, &p.Document, &p.Stage); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}
