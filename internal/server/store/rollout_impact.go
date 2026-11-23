package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ImpactCounts is what devices in one ring of one rollout scope did under a
// range of bundle versions in a window: what the policy-impact gate compares
// between a new bundle and the versions before it. See 0093 for where the
// version on each event comes from.
type ImpactCounts struct {
	// Devices is how many distinct devices produced an event in the window.
	Devices int   `json:"devices"`
	Events  int64 `json:"events"`
	// Blocks are block and quarantine verdicts.
	Blocks int64 `json:"blocks"`
	// Warns are verdicts that stopped to ask the user or someone else:
	// warn, justify, approve.
	Warns int64 `json:"warns"`
	// Overrides are prompts a user went past: a justification given, or an
	// approval granted.
	Overrides int64 `json:"overrides"`
	// Incidents are incidents opened by an event under these versions.
	Incidents int64 `json:"incidents"`
}

// RingImpact counts events and incidents from devices currently in ring and
// in the scope of groupID (nil for tenant-wide; store.InRolloutScope), under
// bundle versions minVersion..maxVersion inclusive, that occurred in
// [from, to).
func (db *DB) RingImpact(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, ring int16,
	minVersion, maxVersion int64, from, to time.Time) (ImpactCounts, error) {
	var c ImpactCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select count(distinct e.device_id),
			       count(*),
			       count(*) filter (where e.verdict in ('block', 'quarantine')),
			       count(*) filter (where e.verdict in ('warn', 'justify', 'approve')),
			       count(*) filter (where coalesce(e.justification, '') <> '' or e.approved)
			from events e
			join devices d on d.id = e.device_id
			where e.bundle_version between $2 and $3
			  and e.occurred_at >= $4 and e.occurred_at < $5
			  and d.rollout_ring = $1 and d.retired_at is null
			  and `+InRolloutScope("d", "$6"), ring, minVersion, maxVersion, from, to, groupID,
		).Scan(&c.Devices, &c.Events, &c.Blocks, &c.Warns, &c.Overrides); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			select count(*)
			from incidents i
			join devices d on d.id = i.device_id
			where i.opened_bundle_version between $2 and $3
			  and i.first_seen >= $4 and i.first_seen < $5
			  and d.rollout_ring = $1 and d.retired_at is null
			  and `+InRolloutScope("d", "$6"), ring, minVersion, maxVersion, from, to, groupID,
		).Scan(&c.Incidents)
	})
	if err != nil {
		return ImpactCounts{}, fmt.Errorf("store: ring impact: %w", err)
	}
	return c, nil
}

// HasEarlierBundle reports whether the scope had any bundle before version:
// without one there is nothing to compare a new bundle's impact with.
func (db *DB) HasEarlierBundle(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, version int64) (bool, error) {
	var ok bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists (select 1 from policy_bundles
			               where device_group_id is not distinct from $1 and version < $2)`,
			groupID, version).Scan(&ok)
	})
	return ok, err
}
