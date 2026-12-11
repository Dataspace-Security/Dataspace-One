package store

import (
	"context"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The full activity log's rows in Postgres (0641): the per-day counts the
// heartbeat carries, and the devices' daily receipts. The activity records
// themselves live in the object-storage archive (internal/server/activity).

// AddDeviceActivityCounts accumulates one heartbeat's activity counts. Each
// row is a delta since the agent's last acknowledged beat, so it is added,
// never assigned. Rows whose day or channel do not parse are skipped: the
// heartbeat they came on is still worth recording.
func (db *DB) AddDeviceActivityCounts(ctx context.Context, tenantID, deviceID uuid.UUID, rows []protocol.ActivityCount) error {
	if len(rows) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, r := range rows {
			day, err := time.Parse("2006-01-02", r.Day)
			if err != nil || r.Channel == "" || len(r.Channel) > 64 {
				continue
			}
			batch.Queue(`
				insert into device_activity_daily
					(tenant_id, device_id, day, channel, evaluated, reported, not_inspected, excluded)
				values (app_current_tenant(), $1, $2, $3, greatest($4::bigint, 0), greatest($5::bigint, 0),
				        greatest($6::bigint, 0), greatest($7::bigint, 0))
				on conflict (tenant_id, device_id, day, channel) do update set
					evaluated     = device_activity_daily.evaluated + excluded.evaluated,
					reported      = device_activity_daily.reported + excluded.reported,
					not_inspected = device_activity_daily.not_inspected + excluded.not_inspected,
					excluded      = device_activity_daily.excluded + excluded.excluded,
					updated_at    = now()`,
				deviceID, day, r.Channel, r.Evaluated, r.Reported, r.NotInspected, r.Excluded)
		}
		if batch.Len() == 0 {
			return nil
		}
		br := tx.SendBatch(ctx, batch)
		for i := 0; i < batch.Len(); i++ {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return fmt.Errorf("store: activity counts: %w", err)
			}
		}
		return br.Close()
	})
}

// DeviceActivityDay is one row of device_activity_daily.
type DeviceActivityDay struct {
	Day          string `json:"day"`
	Channel      string `json:"channel"`
	Evaluated    int64  `json:"evaluated"`
	Reported     int64  `json:"reported"`
	NotInspected int64  `json:"not_inspected"`
	Excluded     int64  `json:"excluded"`
}

// DeviceActivityDays returns a device's daily counts since the given day,
// newest first.
func (db *DB) DeviceActivityDays(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) ([]DeviceActivityDay, error) {
	var out []DeviceActivityDay
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select to_char(day, 'YYYY-MM-DD'), channel, evaluated, reported, not_inspected, excluded
			from device_activity_daily
			where device_id = $1 and day >= $2::date
			order by day desc, channel`, deviceID, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DeviceActivityDay
			if err := rows.Scan(&d.Day, &d.Channel, &d.Evaluated, &d.Reported, &d.NotInspected, &d.Excluded); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: device activity days: %w", err)
	}
	return out, nil
}

// PutActivityReceipts records a device's daily receipts and returns the days
// that are now on record with exactly what the device sent. A day already on
// record with a different count or digest is not replaced: its conflicts
// counter goes up, and the day is left out of the result, so the device keeps
// it and a reviewer sees the disagreement.
func (db *DB) PutActivityReceipts(ctx context.Context, tenantID, deviceID uuid.UUID, rs []protocol.ActivityReceipt) ([]string, error) {
	var ok []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, r := range rs {
			day, err := time.Parse("2006-01-02", r.Day)
			if err != nil || r.Count < 0 || !isHex64(r.SHA256) || (r.PrevSHA256 != "" && !isHex64(r.PrevSHA256)) {
				continue
			}
			var same bool
			err = tx.QueryRow(ctx, `
				with ins as (
					insert into activity_receipts (tenant_id, device_id, day, record_count, sha256, prev_sha256)
					values (app_current_tenant(), $1, $2, $3, $4, $5)
					on conflict (tenant_id, device_id, day) do update set
						conflicts = activity_receipts.conflicts +
							case when activity_receipts.record_count = excluded.record_count
							      and activity_receipts.sha256 = excluded.sha256 then 0 else 1 end
					returning record_count, sha256
				)
				select record_count = $3 and sha256 = $4 from ins`,
				deviceID, day, int64(r.Count), r.SHA256, r.PrevSHA256).Scan(&same)
			if err != nil {
				return fmt.Errorf("store: activity receipt: %w", err)
			}
			if same {
				ok = append(ok, r.Day)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// TenantActivityDays returns the whole tenant's daily counts per channel
// since the given day, summed over its devices, newest first.
func (db *DB) TenantActivityDays(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]DeviceActivityDay, error) {
	var out []DeviceActivityDay
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select to_char(day, 'YYYY-MM-DD'), channel, sum(evaluated)::bigint, sum(reported)::bigint,
			       sum(not_inspected)::bigint, sum(excluded)::bigint
			from device_activity_daily
			where day >= $1::date
			group by day, channel
			order by day desc, channel`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DeviceActivityDay
			if err := rows.Scan(&d.Day, &d.Channel, &d.Evaluated, &d.Reported, &d.NotInspected, &d.Excluded); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: tenant activity days: %w", err)
	}
	return out, nil
}
