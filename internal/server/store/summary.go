package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Summary is the dashboard's headline numbers.
type Summary struct {
	Devices            int `json:"devices"`
	DevicesQuarantined int `json:"devices_quarantined"`
	DevicesSeenToday   int `json:"devices_seen_today"`

	IncidentsOpen          int `json:"incidents_open"`
	IncidentsInvestigating int `json:"incidents_investigating"`
	IncidentsResolvedWeek  int `json:"incidents_resolved_week"`
	// IncidentsOverdue counts open incidents past their SLA, whether or not
	// the escalation sweep (internal/server/maintenance) has already marked
	// them escalated -- the dashboard should not wait on the sweep's own
	// interval to tell an analyst what is already true.
	IncidentsOverdue int `json:"incidents_overdue"`

	// RiskBands counts open incidents by band, which is what the dashboard's
	// distribution bar shows. Ordered low to critical.
	RiskBands map[string]int `json:"risk_bands"`

	EventsDay      int `json:"events_day"`
	EventsBlockDay int `json:"events_block_day"`

	PoliciesEnabled int   `json:"policies_enabled"`
	BundleVersion   int64 `json:"bundle_version"`
}

// GetSummary computes the dashboard in one round trip.
//
// One query rather than eight: the dashboard is the first thing loaded after
// sign-in and the page that gets left open on a wall display, so it is the
// query that runs most often in the whole product.
func (db *DB) GetSummary(ctx context.Context, tenantID uuid.UUID, now time.Time) (Summary, error) {
	s := Summary{RiskBands: map[string]int{"low": 0, "medium": 0, "high": 0, "critical": 0}}

	dayAgo := now.Add(-24 * time.Hour)
	weekAgo := now.Add(-7 * 24 * time.Hour)

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select
			  -- Retired machines are excluded everywhere here. A laptop taken out
			  -- of service will never check in again, so counting it would make
			  -- "devices seen today" fall further behind the fleet size every time
			  -- somebody leaves the company -- a coverage alarm that only ever
			  -- gets worse and never means anything.
			  (select count(*) from devices where retired_at is null),
			  (select count(*) from devices where quarantined_at is not null and retired_at is null),
			  (select count(*) from devices where last_seen_at > $1 and retired_at is null),
			  (select count(*) from incidents where status = 'new'),
			  (select count(*) from incidents where status = 'investigating'),
			  (select count(*) from incidents where status = 'resolved' and updated_at > $2),
			  (select count(*) from incidents where status <> 'resolved' and sla_due_at < $3),
			  (select count(*) from events where occurred_at > $1),
			  (select count(*) from events where occurred_at > $1 and verdict in ('block','quarantine')),
			  (select count(*) from policies where enabled),
			  (select coalesce(max(version), 0) from policy_bundles)`,
			dayAgo, weekAgo, now,
		).Scan(&s.Devices, &s.DevicesQuarantined, &s.DevicesSeenToday,
			&s.IncidentsOpen, &s.IncidentsInvestigating, &s.IncidentsResolvedWeek, &s.IncidentsOverdue,
			&s.EventsDay, &s.EventsBlockDay, &s.PoliciesEnabled, &s.BundleVersion)
		if err != nil {
			return err
		}

		// Bands are derived from the score rather than stored, so changing the
		// thresholds does not require rewriting history.
		rows, err := tx.Query(ctx, `
			select case
			         when risk_score <= 30 then 'low'
			         when risk_score <= 60 then 'medium'
			         when risk_score <= 80 then 'high'
			         else 'critical'
			       end as band,
			       count(*)
			from incidents
			where status <> 'resolved'
			group by band`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var band string
			var count int
			if err := rows.Scan(&band, &count); err != nil {
				return err
			}
			s.RiskBands[band] = count
		}
		return rows.Err()
	})
	if err != nil {
		return Summary{}, fmt.Errorf("store: summary: %w", err)
	}
	return s, nil
}
