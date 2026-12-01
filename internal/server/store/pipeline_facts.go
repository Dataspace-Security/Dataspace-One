package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PipelineFacts is what the Overview's quiet-failure tiles read. Each field
// is a stored row, not a guess: dropped datasets named on the newest bundle
// of each scope, shim timeouts and waiting events the devices last reported,
// and whether this UTC hour already refused an ingest batch.
type PipelineFacts struct {
	DatasetDropped  int
	VerdictTimeouts int64
	// VerdictOverloads is the fleet's saturated-engine counter (0370):
	// operations the device let through because its decision queue was full.
	VerdictOverloads int64
	SpoolDepth        int64
	SpoolingDevices   int
	IngestSaturated   bool
}

// PipelineFacts gathers those rows for one tenant. now selects the ingest
// claim key, which is the UTC hour the ingest service writes.
func (db *DB) PipelineFacts(ctx context.Context, tenantID uuid.UUID, now time.Time) (PipelineFacts, error) {
	var out PipelineFacts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select coalesce(sum(cnt), 0)::int
			from (
				select (
					select count(*)::int
					from jsonb_array_elements(coalesce(b.manifest->'classifiers', '[]'::jsonb)) c
					where c->>'kind' = 'dataset_dropped'
				) as cnt
				from (
					select distinct on (device_group_id) manifest
					from policy_bundles
					order by device_group_id, version desc
				) b
			) s`).Scan(&out.DatasetDropped); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select coalesce(sum(health_verdict_timeouts), 0),
			       coalesce(sum(health_verdict_overloads), 0),
			       coalesce(sum(health_spool_depth), 0),
			       count(*) filter (where health_spool_depth > 0)
			from devices
			where retired_at is null and uninstalled_at is null`).
			Scan(&out.VerdictTimeouts, &out.VerdictOverloads, &out.SpoolDepth, &out.SpoolingDevices); err != nil {
			return err
		}
		key := now.UTC().Format("2006-01-02T15")
		return tx.QueryRow(ctx, `
			select exists (
				select 1 from notification_claims
				where kind = 'ingest_saturated' and claim_key = $1
			)`, key).Scan(&out.IngestSaturated)
	})
	if err != nil {
		return PipelineFacts{}, fmt.Errorf("store: pipeline facts: %w", err)
	}
	return out, nil
}
