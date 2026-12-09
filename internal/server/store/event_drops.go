package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EventDrop is one endpoint report of events its spool lost (0470).
type EventDrop struct {
	ID         uuid.UUID      `json:"id"`
	DeviceID   uuid.UUID      `json:"device_id"`
	ReportedAt time.Time      `json:"reported_at"`
	Dropped    int            `json:"dropped"`
	ByReason   map[string]int `json:"by_reason"`
	ByPriority map[string]int `json:"by_priority"`
	OldestAt   *time.Time     `json:"oldest_at,omitempty"`
	NewestAt   *time.Time     `json:"newest_at,omitempty"`
	Since      *time.Time     `json:"since,omitempty"`
}

// dropKeys bounds what an endpoint may put in a breakdown: the reasons and
// priorities the agent defines (internal/agent/spool). Anything else is
// dropped from the breakdown -- the count itself is always kept -- so a
// misbehaving endpoint cannot grow the row without bound.
var dropKeys = map[string]bool{
	"evicted": true, "refused": true, "unreadable": true, "write_failed": true,
	"low": true, "normal": true, "high": true, "critical": true,
}

func cleanBreakdown(in map[string]int) map[string]int {
	out := map[string]int{}
	for k, v := range in {
		if dropKeys[k] && v > 0 {
			out[k] = v
		}
	}
	return out
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// RecordEventDrops stores one endpoint report of lost events. A report of
// nothing is not stored.
func (db *DB) RecordEventDrops(ctx context.Context, tenantID, deviceID uuid.UUID, at time.Time, d EventDrop) error {
	if d.Dropped <= 0 {
		return nil
	}
	reasons, err := json.Marshal(cleanBreakdown(d.ByReason))
	if err != nil {
		return err
	}
	priorities, err := json.Marshal(cleanBreakdown(d.ByPriority))
	if err != nil {
		return err
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into device_event_drops
			  (tenant_id, device_id, reported_at, dropped, by_reason, by_priority, oldest_at, newest_at, since)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			tenantID, deviceID, at, d.Dropped, reasons, priorities, d.OldestAt, d.NewestAt, d.Since)
		return err
	})
}

// EventDrops lists a device's loss reports, newest first, at most limit.
func (db *DB) EventDrops(ctx context.Context, tenantID, deviceID uuid.UUID, limit int) ([]EventDrop, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []EventDrop
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, device_id, reported_at, dropped, by_reason, by_priority, oldest_at, newest_at, since
			from device_event_drops where device_id = $1
			order by reported_at desc limit $2`, deviceID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d EventDrop
			var reasons, priorities []byte
			if err := rows.Scan(&d.ID, &d.DeviceID, &d.ReportedAt, &d.Dropped, &reasons, &priorities,
				&d.OldestAt, &d.NewestAt, &d.Since); err != nil {
				return err
			}
			_ = json.Unmarshal(reasons, &d.ByReason)
			_ = json.Unmarshal(priorities, &d.ByPriority)
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// EventDropFrom turns an endpoint's report into a row.
func EventDropFrom(count int, byReason, byPriority map[string]int, oldest, newest, since time.Time) EventDrop {
	return EventDrop{Dropped: count, ByReason: byReason, ByPriority: byPriority,
		OldestAt: optTime(oldest), NewestAt: optTime(newest), Since: optTime(since)}
}
