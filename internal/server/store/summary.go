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
	// EventsEnforcedDay counts events whose verdict the endpoint carried out
	// (the enforced flag is set): "blocked today" is a count of operations
	// stopped, not of verdicts that said block while a device in monitor mode
	// let the operation go ahead.
	EventsEnforcedDay int `json:"events_enforced_day"`

	PoliciesEnabled int   `json:"policies_enabled"`
	BundleVersion   int64 `json:"bundle_version"`
}

// GetSummary computes the dashboard in one round trip.
//
// One query rather than eight: the dashboard is the first thing loaded after
// sign-in and the page that gets left open on a wall display, so it is the
// query that runs most often in the whole product.
func (db *DB) GetSummary(ctx context.Context, tenantID uuid.UUID, now time.Time) (Summary, error) {
	return db.summaryOver(ctx, tenantID, now, 24*time.Hour)
}

// summaryOver is GetSummary with the event window as a parameter. Only the
// event counts move with it: "devices seen today" and "resolved this week"
// are fleet-health and throughput facts with their own natural periods, and
// a 30-day view of events is not a request to call a laptop that last spoke
// three weeks ago "reporting".
func (db *DB) summaryOver(ctx context.Context, tenantID uuid.UUID, now time.Time, window time.Duration) (Summary, error) {
	s := Summary{RiskBands: map[string]int{"low": 0, "medium": 0, "high": 0, "critical": 0}}

	dayAgo := now.Add(-24 * time.Hour)
	weekAgo := now.Add(-7 * 24 * time.Hour)
	since := now.Add(-window)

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
			  (select count(*) from incidents where status in ('investigating', 'waiting')),
			  (select count(*) from incidents where status in ('resolved', 'closed') and resolved_at > $2),
			  (select count(*) from incidents where status not in ('resolved', 'closed') and sla_due_at < $3),
			  (select count(*) from events where occurred_at > $4),
			  (select count(*) from events where occurred_at > $4 and verdict in ('block','quarantine')),
			(select count(*) from events where occurred_at > $4 and enforced),
			  (select count(*) from policies where enabled),
			  (select coalesce(max(version), 0) from policy_bundles)`,
			dayAgo, weekAgo, now, since,
		).Scan(&s.Devices, &s.DevicesQuarantined, &s.DevicesSeenToday,
			&s.IncidentsOpen, &s.IncidentsInvestigating, &s.IncidentsResolvedWeek, &s.IncidentsOverdue,
			&s.EventsDay, &s.EventsBlockDay, &s.EventsEnforcedDay, &s.PoliciesEnabled, &s.BundleVersion)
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
			where status not in ('resolved', 'closed')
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

// SummaryRange is the window the dashboard asks for. Three fixed choices
// rather than a free duration: every one of them maps to a bucket size the
// trend can be drawn at, and a range nobody can type cannot be mistyped.
type SummaryRange string

const (
	SummaryRangeDay   SummaryRange = "24h"
	SummaryRangeWeek  SummaryRange = "7d"
	SummaryRangeMonth SummaryRange = "30d"
)

// ParseSummaryRange accepts exactly the three documented values.
func ParseSummaryRange(raw string) (SummaryRange, bool) {
	switch SummaryRange(raw) {
	case SummaryRangeDay, SummaryRangeWeek, SummaryRangeMonth:
		return SummaryRange(raw), true
	}
	return "", false
}

// Window is the range's length.
func (r SummaryRange) Window() time.Duration {
	switch r {
	case SummaryRangeWeek:
		return 7 * 24 * time.Hour
	case SummaryRangeMonth:
		return 30 * 24 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// Bucket is the width of one point on the range's trend: hourly over a day,
// daily otherwise. 24, 7 and 30 points -- enough to see a shape, few enough
// that one row per bucket is a trivial group-by.
func (r SummaryRange) Bucket() time.Duration {
	if r == SummaryRangeDay {
		return time.Hour
	}
	return 24 * time.Hour
}

// Buckets is how many points the trend has.
func (r SummaryRange) Buckets() int {
	return int(r.Window() / r.Bucket())
}

// RangedSummary is Summary over a chosen window, plus the figures that only
// make sense once there is a window to speak of.
//
// EventsDay and EventsBlockDay keep their names and their JSON keys: the
// console reads them whatever the range, and the echoed Range says what
// period they cover. Everything in the embedded Summary that is not an
// event count is unchanged by the range (see summaryOver).
type RangedSummary struct {
	Summary
	Range SummaryRange `json:"range"`

	// IncidentsOpened is incidents first seen inside the window -- the rate
	// at which work is arriving, as opposed to IncidentsOpen, the backlog.
	IncidentsOpened int `json:"incidents_opened"`

	// EventsSeries is the event count per bucket, oldest first, exactly
	// Buckets() long with zeros where nothing happened; the console draws it
	// as the trend. The last bucket is the one ending now and so is partial.
	EventsSeries []int `json:"events_series"`

	// The Overview's G1/G3 figures (fillOverviewSeries, overview_p1.go).
	// EventsSeriesByChannel splits EventsSeries by channel group (keys in
	// SummaryChannels; the six add up to EventsSeries bucket for bucket).
	// EventsSeriesPrev and EventsPrev are the same buckets and total over the
	// window before this one.
	EventsSeriesByChannel map[string][]int `json:"events_series_by_channel"`
	EventsSeriesPrev      []int            `json:"events_series_prev"`
	EventsPrev            int              `json:"events_prev"`
	// MTTRHours is the median hours from first seen to resolved over the
	// incidents resolved in the window (IncidentsResolved of them); null when
	// none was. MTTRHoursPrev is the same over the window before; MTTRSeries
	// per bucket, null where nothing was resolved.
	MTTRHours         *float64   `json:"mttr_hours"`
	MTTRHoursPrev     *float64   `json:"mttr_hours_prev"`
	MTTRSeries        []*float64 `json:"mttr_series"`
	IncidentsResolved int        `json:"incidents_resolved"`
}

// GetSummaryRange computes the dashboard over one of the fixed windows.
//
// A second round trip on top of summaryOver rather than one bigger query:
// the trend is a group-by over the same rows the headline count scans, and
// keeping it separate keeps GetSummary -- the query the wall display runs
// every thirty seconds -- exactly what it was.
func (db *DB) GetSummaryRange(ctx context.Context, tenantID uuid.UUID, now time.Time, r SummaryRange) (RangedSummary, error) {
	base, err := db.summaryOver(ctx, tenantID, now, r.Window())
	if err != nil {
		return RangedSummary{}, err
	}
	out := RangedSummary{Summary: base, Range: r, EventsSeries: make([]int, r.Buckets())}
	since := now.Add(-r.Window())

	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`select count(*) from incidents where first_seen > $1`, since,
		).Scan(&out.IncidentsOpened); err != nil {
			return err
		}

		// Buckets are counted back from now, so the last point is always
		// "the most recent hour/day" however the window lines up with the
		// clock; occurred_at > since keeps every age strictly inside the
		// window and so every index inside the slice.
		rows, err := tx.Query(ctx, `
			select floor(extract(epoch from ($2::timestamptz - occurred_at)) / $3)::int as age, count(*)
			from events
			where occurred_at > $1 and occurred_at <= $2
			group by age`,
			since, now, r.Bucket().Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var age, count int
			if err := rows.Scan(&age, &count); err != nil {
				return err
			}
			if idx := len(out.EventsSeries) - 1 - age; idx >= 0 && idx < len(out.EventsSeries) {
				out.EventsSeries[idx] += count
			}
		}
		return rows.Err()
	})
	if err == nil {
		err = db.fillOverviewSeries(ctx, tenantID, now, r, &out)
	}
	if err != nil {
		return RangedSummary{}, fmt.Errorf("store: summary range: %w", err)
	}
	return out, nil
}
