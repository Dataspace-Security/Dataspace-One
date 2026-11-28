package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ContentFleet is what detection content the fleet is actually running, as
// opposed to what the control plane is distributing.
//
// The distinction is the whole point of the table these numbers come from. A
// pack is signed by the vendor, verified again by each agent, and applied on the
// endpoint -- so "we shipped version 12" and "the fleet is on version 12" are
// two different claims, and only the second one is worth anything to a
// compliance officer asking whether detection is current.
type ContentFleet struct {
	// Reporting is live devices that have reported since content was introduced.
	Reporting int
	// OnVersion is how many of those are running the version given to the query.
	OnVersion int
	// Rejected is how many refused a pack they were handed.
	//
	// The number that matters. One is a file that copied badly. Several, across
	// machines with nothing else in common, is a distribution path that has been
	// interfered with -- and until this was counted it existed only in the local
	// log of each affected endpoint.
	Rejected int
	// Behind counts live devices on an older pack than the one being
	// distributed, which is ordinary for a laptop that has been shut in a drawer
	// and is worth seeing anyway.
	Behind int
}

// ContentStatus counts how the tenant's live devices compare with a version.
//
// Retired devices are excluded throughout, for the same reason they leave the
// fleet counts everywhere else: a machine that will never report again would
// otherwise drag the fleet permanently behind.
func (db *DB) ContentStatus(ctx context.Context, tenantID uuid.UUID, want int) (ContentFleet, error) {
	var f ContentFleet
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) filter (where last_seen_at is not null),
			       count(*) filter (where last_seen_at is not null
			                          and health_content_version = $1),
			       count(*) filter (where health_content_rejected),
			       count(*) filter (where last_seen_at is not null
			                          and health_content_version < $1
			                          and not health_content_rejected)
			from devices
			where retired_at is null`, want,
		).Scan(&f.Reporting, &f.OnVersion, &f.Rejected, &f.Behind)
	})
	if err != nil {
		return ContentFleet{}, fmt.Errorf("store: content status: %w", err)
	}
	return f, nil
}

// CustomDetectorDrop is one tenant detector the endpoints would not all run:
// how many live devices dropped it, and the reason the most recent reporter
// gave.
type CustomDetectorDrop struct {
	DetectorID string
	Devices    int
	Reason     string
	// UpdatedAt is when the most recent report naming this detector arrived.
	UpdatedAt time.Time
}

// CustomDetectorDrops groups health_custom_rejected (0123) by detector id
// across the tenant's live devices: the console's "Rejected on N devices:
// <reason>" line is this query. A device that no longer drops the detector
// reports {} and stops counting, so the figure tracks the present state
// rather than accumulating history. Retired devices and devices carrying an
// uninstall tombstone are left out: neither is running anything.
func (db *DB) CustomDetectorDrops(ctx context.Context, tenantID uuid.UUID) ([]CustomDetectorDrop, error) {
	var out []CustomDetectorDrop
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select detector_id,
			       count(*)::int,
			       (array_agg(reason order by reported_at desc nulls last))[1],
			       max(reported_at)
			from (
				select j.key   as detector_id,
				       j.value as reason,
				       d.health_reported_at as reported_at
				from devices d
				cross join lateral jsonb_each_text(d.health_custom_rejected) as j(key, value)
				where d.retired_at is null
				  and d.uninstalled_at is null
				  and d.health_custom_rejected <> '{}'::jsonb
			) named
			group by detector_id
			order by 2 desc, detector_id`,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				d  CustomDetectorDrop
				at *time.Time
			)
			if err := rows.Scan(&d.DetectorID, &d.Devices, &d.Reason, &at); err != nil {
				return err
			}
			if at != nil {
				d.UpdatedAt = *at
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: custom detector drops: %w", err)
	}
	return out, nil
}

// DevicesRejectingContent names the devices that refused a content pack, for the
// operator who has just seen the count and needs to know which machines.
//
// Capped: the answer to "four thousand devices rejected it" is not a list of
// four thousand hostnames, it is that the pack or the distribution is broken.
func (db *DB) DevicesRejectingContent(ctx context.Context, tenantID uuid.UUID, limit int) ([]Device, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, machine_id, hostname, os,
			       coalesce(agent_version, ''), last_seen_at,
			       health_content_version
			from devices
			where retired_at is null and health_content_rejected
			order by last_seen_at desc nulls last
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.MachineID, &d.Hostname, &d.OS,
				&d.AgentVersion, &d.LastSeenAt, &d.ContentVersion); err != nil {
				return err
			}
			d.ContentRejected = true
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: devices rejecting content: %w", err)
	}
	return out, nil
}
