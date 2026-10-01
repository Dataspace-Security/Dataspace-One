package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What one tenant consumes, read off the tables that already hold it.
//
// Nothing here is a new collector. Every number is a different read of rows
// ingest, enrollment, the dataset indexer and the bundle compiler already
// write: the usage page asks "how much" of data every other page shows one
// row at a time. The only thing this file adds is the bucketing -- per day for
// the chart, per minute and per device-hour for the peaks the quota table
// compares against the server's own limits.

// UsageDay is one calendar day (UTC) of ingested events.
type UsageDay struct {
	Day   time.Time
	Total int64
	// WouldBlock counts block and quarantine verdicts, enforced or not -- the
	// same predicate GetSummary's events_block_day uses, so the chart and the
	// dashboard tile never disagree about what "would block" means.
	WouldBlock int64
}

// ChannelCount is how many events one channel produced in the window.
type ChannelCount struct {
	Channel string
	Events  int64
}

// Usage is one tenant's consumption over a window, plus the standing counts
// (devices, datasets, members) that have no window at all.
type Usage struct {
	// DevicesLive is devices not retired: the seats this tenant occupies, by
	// the same rule SeatUsage and GetSummary count by.
	DevicesLive int
	// SeatLimit is tenants.seat_limit when that column exists, nil otherwise.
	// The column is not part of this schema yet; see UsageFor.
	SeatLimit *int

	// OldestEvent is the occurred_at of the earliest event still held, nil
	// when there are none. Retention is measured, not asserted -- the same
	// stance OldestEventAge takes for the compliance probes.
	OldestEvent *time.Time

	Datasets       int
	DatasetRecords int64
	// Fingerprints and FingerprintShingles are the document-fingerprint
	// equivalents: one index per document, shingles being its rows.
	Fingerprints        int
	FingerprintShingles int64

	Days     []UsageDay
	Channels []ChannelCount

	// Peaks within the window, for the quota table.
	//
	// PeakDeviceHour is the most events one device sent in any one hour.
	// PeakMinute is the most events the whole tenant sent in any one minute,
	// the shape the per-tenant ingest throttle is expressed in.
	// PeakEvidenceBytes is the largest evidence blob on any one event.
	PeakDeviceHour    int64
	PeakMinute        int64
	PeakEvidenceBytes int64

	// SIEMDestinations is enabled destinations, each of which holds one
	// delivery cursor over the events table.
	SIEMDestinations int
	// BundleBytes is the largest compiled bundle in the window, or the latest
	// bundle's size when none was compiled in the window: the number the
	// bundle size limit is checked against is the one still being served.
	BundleBytes int64
	// Members is human console accounts that are not disabled.
	Members int
}

// UsageFor reads one tenant's usage for the window [since, now].
//
// Days are bucketed in UTC and every day in the window is present, zero or
// not: a chart that skips quiet days draws a lie about when things happened.
// The window's first day is since's day; the last is now's.
func (db *DB) UsageFor(ctx context.Context, tenantID uuid.UUID, since, now time.Time) (Usage, error) {
	var u Usage
	since = since.UTC()
	now = now.UTC()

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Standing counts first. One statement, the same reason GetSummary
		// is one statement: this page is cheap to leave open.
		err := tx.QueryRow(ctx, `
			select
			  (select count(*) from devices where retired_at is null),
			  (select min(occurred_at) from events),
			  (select count(*) from edm_datasets),
			  (select coalesce(sum(records), 0) from edm_datasets),
			  (select count(*) from fingerprints),
			  (select coalesce(sum(shingles), 0) from fingerprints),
			  (select count(*) from siem_destinations where enabled),
			  (select count(*) from users where not is_service_account and not disabled)`,
		).Scan(&u.DevicesLive, &u.OldestEvent, &u.Datasets, &u.DatasetRecords,
			&u.Fingerprints, &u.FingerprintShingles, &u.SIEMDestinations, &u.Members)
		if err != nil {
			return err
		}

		// tenants.seat_limit is not in this schema; a sibling change may add
		// it. Asked for through information_schema rather than referenced
		// directly, because a query naming a column that does not exist fails
		// at parse time and would take the whole page with it. Either answer
		// is honest: the limit, or "there is no limit column here".
		var hasSeatLimit bool
		if err := tx.QueryRow(ctx, `
			select exists (
			  select 1 from information_schema.columns
			  where table_schema = current_schema()
			    and table_name = 'tenants' and column_name = 'seat_limit')`,
		).Scan(&hasSeatLimit); err != nil {
			return err
		}
		if hasSeatLimit {
			var limit *int
			if err := tx.QueryRow(ctx,
				`select seat_limit from tenants where id = $1`, tenantID,
			).Scan(&limit); err != nil {
				return err
			}
			u.SeatLimit = limit
		}

		// Bundle size: the largest compiled in the window, else the latest.
		err = tx.QueryRow(ctx, `
			select coalesce(
			  (select max(octet_length(payload)) from policy_bundles where compiled_at >= $1),
			  (select octet_length(payload) from policy_bundles order by version desc limit 1),
			  0)`, since,
		).Scan(&u.BundleBytes)
		if err != nil {
			return err
		}

		// Peaks within the window. Three grouped scans over the same range;
		// events_tenant_time_idx bounds each of them to the window.
		err = tx.QueryRow(ctx, `
			select
			  coalesce((select max(c) from (
			     select count(*) c from events
			     where occurred_at >= $1 and occurred_at <= $2
			     group by device_id, date_trunc('hour', occurred_at)) t), 0),
			  coalesce((select max(c) from (
			     select count(*) c from events
			     where occurred_at >= $1 and occurred_at <= $2
			     group by date_trunc('minute', occurred_at)) t), 0),
			  coalesce((select max(octet_length(evidence)) from events
			     where occurred_at >= $1 and occurred_at <= $2), 0)`,
			since, now,
		).Scan(&u.PeakDeviceHour, &u.PeakMinute, &u.PeakEvidenceBytes)
		if err != nil {
			return err
		}

		// Per day. Grouped in UTC explicitly: date_trunc on a timestamptz
		// otherwise follows the session's time zone, and a day boundary that
		// moves with whoever configured the connection is not a day.
		rows, err := tx.Query(ctx, `
			select date_trunc('day', occurred_at at time zone 'UTC') as day,
			       count(*),
			       count(*) filter (where verdict in ('block', 'quarantine'))
			from events
			where occurred_at >= $1 and occurred_at <= $2
			group by day
			order by day`, since, now)
		if err != nil {
			return err
		}
		byDay := map[time.Time]UsageDay{}
		for rows.Next() {
			var d UsageDay
			if err := rows.Scan(&d.Day, &d.Total, &d.WouldBlock); err != nil {
				rows.Close()
				return err
			}
			// Scanned as a naive timestamp (the at time zone cast strips the
			// zone); pin it to UTC so the map key matches the fill below.
			d.Day = time.Date(d.Day.Year(), d.Day.Month(), d.Day.Day(), 0, 0, 0, 0, time.UTC)
			byDay[d.Day] = d
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		first := time.Date(since.Year(), since.Month(), since.Day(), 0, 0, 0, 0, time.UTC)
		last := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		u.Days = make([]UsageDay, 0, int(last.Sub(first).Hours()/24)+1)
		for day := first; !day.After(last); day = day.AddDate(0, 0, 1) {
			if d, ok := byDay[day]; ok {
				u.Days = append(u.Days, d)
			} else {
				u.Days = append(u.Days, UsageDay{Day: day})
			}
		}

		// Per channel, busiest first.
		rows, err = tx.Query(ctx, `
			select channel, count(*)
			from events
			where occurred_at >= $1 and occurred_at <= $2
			group by channel
			order by count(*) desc, channel`, since, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		u.Channels = []ChannelCount{}
		for rows.Next() {
			var c ChannelCount
			if err := rows.Scan(&c.Channel, &c.Events); err != nil {
				return err
			}
			u.Channels = append(u.Channels, c)
		}
		return rows.Err()
	})
	if err != nil {
		return Usage{}, fmt.Errorf("store: usage: %w", err)
	}
	return u, nil
}
