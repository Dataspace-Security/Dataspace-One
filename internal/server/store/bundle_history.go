package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What the console needs to say what is live, what is not yet, and how two
// published versions differ. See migration 0092.

// ErrNoEarlierBundle is a rollback with nothing to roll back to: the bundle
// being rolled back is the first its scope ever had.
var ErrNoEarlierBundle = errors.New("store: no earlier bundle in that scope")

// ErrNewerBundle is a rollback of a bundle that is no longer its scope's
// newest: something has been published over it, and rolling it back would
// silently undo that too.
var ErrNewerBundle = errors.New("store: a newer bundle has been published in that scope")

const bundleDetailColumns = `b.id, b.tenant_id, b.device_group_id, b.version, b.signing_key_id,
       b.policy_count, b.compiled_at, b.manifest, coalesce(b.note, ''), b.restored_from,
       b.compiled_by, coalesce(u.email, ''), b.honours_create_incident`

func scanBundleDetail(row pgx.Row, payload bool) (Bundle, error) {
	var b Bundle
	var manifest []byte
	dest := []any{&b.ID, &b.TenantID, &b.DeviceGroupID, &b.Version, &b.SigningKeyID,
		&b.PolicyCount, &b.CompiledAt, &manifest, &b.Note, &b.RestoredFrom,
		&b.CompiledBy, &b.CompiledByEmail, &b.HonoursCreateIncident}
	if payload {
		dest = append(dest, &b.Payload, &b.Signature)
	}
	if err := row.Scan(dest...); err != nil {
		return Bundle{}, err
	}
	if len(manifest) > 0 {
		b.Manifest = manifest
	}
	return b, nil
}

// BundleByVersion reads one published bundle in full, payload included: what
// a restore republishes and what a comparison falls back to for a bundle
// published before its manifest was recorded.
func (db *DB) BundleByVersion(ctx context.Context, tenantID uuid.UUID, version int64) (Bundle, error) {
	var b Bundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		b, err = scanBundleDetail(tx.QueryRow(ctx, `
			select `+bundleDetailColumns+`, b.payload, b.signature
			from policy_bundles b
			left join users u on u.id = b.compiled_by
			where b.version = $1`, version), true)
		return err
	})
	return b, err
}

// LatestBundlePerScope returns the newest bundle of every scope that has one:
// the tenant-wide bundle and each device group that was published for.
//
// The payload is read only where no manifest was recorded -- the one case
// the caller needs it for -- so a tenant whose bundles all carry manifests
// never pulls megabytes of dataset index to render a status bar.
func (db *DB) LatestBundlePerScope(ctx context.Context, tenantID uuid.UUID) ([]Bundle, error) {
	var out []Bundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct on (b.device_group_id) `+bundleDetailColumns+`,
			       case when b.manifest is null then b.payload end,
			       ''::bytea
			from policy_bundles b
			left join users u on u.id = b.compiled_by
			order by b.device_group_id nulls first, b.version desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			b, err := scanBundleDetail(rows, true)
			if err != nil {
				return err
			}
			b.Signature = nil
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// RollbackTarget picks the version a rollback of `version` returns its scope
// to: the newest earlier bundle in the same scope that was not itself halted
// or rolled back -- the previous version, skipping any already known to be
// bad, and skipping the version a restore was itself restored from. `version` must still be its scope's newest (else ErrNewerBundle):
// rolling back something published over would silently undo the newer one.
func (db *DB) RollbackTarget(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, version int64) (int64, error) {
	var target int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var newer bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from policy_bundles
			               where device_group_id is not distinct from $1 and version > $2)`,
			groupID, version).Scan(&newer); err != nil {
			return err
		}
		if newer {
			return ErrNewerBundle
		}
		return tx.QueryRow(ctx, `
			select b.version
			from policy_bundles b
			left join policy_rollouts r on r.bundle_id = b.id
			where b.device_group_id is not distinct from $1
			  and b.version < $2
			  and coalesce(r.status, 'complete') not in ('halted', 'rolled_back')
			  -- A restore already carries its source's content; going "back"
			  -- to that would republish what is live.
			  and b.version <> coalesce((select restored_from from policy_bundles
			                             where version = $2), 0)
			order by b.version desc
			limit 1`, groupID, version).Scan(&target)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNoEarlierBundle
	}
	return target, err
}

// RolloutByID reads one rollout, whatever its status.
func (db *DB) RolloutByID(ctx context.Context, tenantID, rolloutID uuid.UUID) (Rollout, error) {
	var r Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanRollout(tx.QueryRow(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			where r.id = $1`, rolloutID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Rollout{}, ErrNoRollout
	}
	return r, err
}

// RollingInScope returns the rollout still in progress in one scope, moving
// or paused, if any: the one a publish to that scope would supersede.
func (db *DB) RollingInScope(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) (Rollout, error) {
	var r Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanRollout(tx.QueryRow(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			where r.status in `+activeStatuses+`
			  and b.device_group_id is not distinct from $1
			order by b.version desc
			limit 1`, groupID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Rollout{}, ErrNoRollout
	}
	return r, err
}

// ReviewPolicy is one policy as the publish review needs it: whether it is
// on, and when it was created, which tells a policy turned back on apart
// from one that never existed when the live bundle was cut.
type ReviewPolicy struct {
	ID             uuid.UUID
	Name           string
	Enabled        bool
	CurrentVersion int
	CreatedAt      time.Time
}

// ReviewPolicies lists every policy, enabled or not.
func (db *DB) ReviewPolicies(ctx context.Context, tenantID uuid.UUID) ([]ReviewPolicy, error) {
	var out []ReviewPolicy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, name, enabled, current_version, created_at
			from policies
			order by eval_order, id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p ReviewPolicy
			if err := rows.Scan(&p.ID, &p.Name, &p.Enabled, &p.CurrentVersion, &p.CreatedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// FingerprintDigest is a fingerprint as a manifest sees it: everything a
// bundle would carry, with the filter itself reduced to its SHA-256 and the
// salt left out (it never changes what a fingerprint matches).
type FingerprintDigest struct {
	Name       string
	Shingles   int
	Hashes     int
	BitsSHA256 []byte
}

// FingerprintDigests is LoadFingerprints without the filters or the sealed
// salts: hashed in the database, so asking "did a fingerprint change since
// the live bundle" moves 32 bytes per fingerprint, not the filter, and never
// opens a sealed salt.
func (db *DB) FingerprintDigests(ctx context.Context, tenantID uuid.UUID) ([]FingerprintDigest, error) {
	var out []FingerprintDigest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select name, shingles, hashes, sha256(bits || passages)
			from fingerprints
			order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f FingerprintDigest
			if err := rows.Scan(&f.Name, &f.Shingles, &f.Hashes, &f.BitsSHA256); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: fingerprint digests: %w", err)
	}
	return out, nil
}

// DatasetDigest is FingerprintDigest's twin for an exact-match dataset.
type DatasetDigest struct {
	Name       string
	Fields     []string
	Records    int
	Hashes     int
	Linked     bool
	BitsSHA256 []byte
}

// DatasetDigests is LoadDatasets reduced the same way, for the named sets.
func (db *DB) DatasetDigests(ctx context.Context, tenantID uuid.UUID, names []string) ([]DatasetDigest, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var out []DatasetDigest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select name, fields, records, hashes, linked, sha256(bits)
			from edm_datasets
			where name = any($1)
			order by name`, names)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DatasetDigest
			var fields []byte
			if err := rows.Scan(&d.Name, &fields, &d.Records, &d.Hashes, &d.Linked, &d.BitsSHA256); err != nil {
				return err
			}
			if err := json.Unmarshal(fields, &d.Fields); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: dataset digests: %w", err)
	}
	return out, nil
}

// CreateRolloutReplacing starts a rollout for a bundle that rolls another
// back: in the same transaction, the rolled-back rollout is closed as
// rolled_back (from rolling, halted or complete), so no device that has not yet taken
// the bad bundle is ever offered it again, and the new bundle starts at the
// internal ring like every other.
func (db *DB) CreateRolloutReplacing(ctx context.Context, tenantID, bundleID, rolledBack uuid.UUID) (Rollout, error) {
	return db.CreateRolloutWith(ctx, tenantID, bundleID, RolloutOptions{AutoPromote: true, RolledBack: &rolledBack})
}

// GroupBundleVersions maps each device group that has a bundle of its own to
// that bundle's newest version. A group in this map is served its own bundle
// and never the tenant-wide one, so a tenant-wide publish does not reach it.
func (db *DB) GroupBundleVersions(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]int64, error) {
	out := map[uuid.UUID]int64{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select device_group_id, max(version)
			from policy_bundles
			where device_group_id is not null
			group by device_group_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var v int64
			if err := rows.Scan(&id, &v); err != nil {
				return err
			}
			out[id] = v
		}
		return rows.Err()
	})
	return out, err
}
