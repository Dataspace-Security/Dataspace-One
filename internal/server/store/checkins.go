package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Checkin is one recorded heartbeat: when the device was heard, and the
// agent and policy versions it reported. Repeated beats of the same versions
// inside an hour are not stored.
type Checkin struct {
	SeenAt        time.Time `json:"seen_at"`
	AgentVersion  string    `json:"agent_version"`
	BundleVersion int64     `json:"bundle_version"`
}

// RecordCheckin stores a heartbeat when it is not a repeat of the last hour's
// versions. The device page reads the rows back; the retention sweep deletes
// them with the tenant's events.
func (db *DB) RecordCheckin(ctx context.Context, tenantID, deviceID uuid.UUID, at time.Time, agentVersion string, bundleVersion int64) error {
	if len(agentVersion) > 80 {
		agentVersion = agentVersion[:80]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into device_checkins (tenant_id, device_id, seen_at, agent_version, bundle_version)
			select $1, $2, $3, $4, $5
			where not exists (
				select 1 from device_checkins
				where device_id = $2
				  and agent_version = $4
				  and bundle_version = $5
				  and seen_at > $3::timestamptz - interval '1 hour'
			)`,
			tenantID, deviceID, at, agentVersion, bundleVersion)
		return err
	})
}

// Checkins returns the newest recorded check-ins for one device, newest first.
func (db *DB) Checkins(ctx context.Context, tenantID, deviceID uuid.UUID, limit int) ([]Checkin, error) {
	if limit <= 0 || limit > 48 {
		limit = 48
	}
	var out []Checkin
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select seen_at, agent_version, bundle_version
			from device_checkins
			where device_id = $1
			order by seen_at desc
			limit $2`, deviceID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Checkin
			if err := rows.Scan(&c.SeenAt, &c.AgentVersion, &c.BundleVersion); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// PurgeCheckinsBefore deletes up to limit check-ins older than cutoff.
// The cutoff is the tenant's event window, the same one events use.
// InSystem because the sweep is not a tenant session; the tenant is the
// predicate, as it is for events.
func (db *DB) PurgeCheckinsBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select tenant_id, device_id, seen_at
				from device_checkins
				where tenant_id = $1 and seen_at < $2
				order by seen_at
				limit $3
			)
			delete from device_checkins c
			using doomed d
			where c.tenant_id = d.tenant_id
			  and c.device_id = d.device_id
			  and c.seen_at = d.seen_at`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	return n, err
}
