package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The Overview's server-side figures (gaps G1, G2, G3, G5, GA5, GA7): the
// per-channel trend and the previous period, time to resolve, where data
// tried to go, the fleet's blocking capability per operating system, the
// inputs of the posture score and its daily snapshot.

// SummaryChannels are the keys of RangedSummary.EventsSeriesByChannel, in the
// chart's order. "other" catches every channel the five do not name
// (clipboard, print, file writes, screenshots, ...), so the six series always
// add up to EventsSeries bucket for bucket.
var SummaryChannels = []string{"browser", "email", "usb", "cloud", "ai", "other"}

// channelGroupSQL maps an event's channel token onto a SummaryChannels key.
const channelGroupSQL = `case
	when channel = 'browser_upload' then 'browser'
	when channel = 'email' then 'email'
	when channel in ('usb', 'removable') then 'usb'
	when channel = 'cloud_sync' then 'cloud'
	when channel in ('ai_prompt', 'ai_response') then 'ai'
	else 'other'
end`

// fillOverviewSeries adds the G1 and G3 figures to a ranged summary: the
// channel split of the trend, the previous period's trend and total, and the
// median time to resolve over this window and the one before it.
func (db *DB) fillOverviewSeries(ctx context.Context, tenantID uuid.UUID, now time.Time, r SummaryRange, out *RangedSummary) error {
	n := r.Buckets()
	bucket := r.Bucket().Seconds()
	since := now.Add(-r.Window())
	prevSince := since.Add(-r.Window())

	out.EventsSeriesByChannel = make(map[string][]int, len(SummaryChannels))
	for _, c := range SummaryChannels {
		out.EventsSeriesByChannel[c] = make([]int, n)
	}
	out.EventsSeriesPrev = make([]int, n)
	out.MTTRSeries = make([]*float64, n)

	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The channel split, bucketed exactly as EventsSeries is (counted back
		// from now, so index n-1 is the bucket ending now).
		rows, err := tx.Query(ctx, `
			select floor(extract(epoch from ($2::timestamptz - occurred_at)) / $3)::int as age,
			       `+channelGroupSQL+` as grp, count(*)
			from events
			where occurred_at > $1 and occurred_at <= $2
			group by age, grp`,
			since, now, bucket)
		if err != nil {
			return err
		}
		for rows.Next() {
			var age, count int
			var grp string
			if err := rows.Scan(&age, &grp, &count); err != nil {
				rows.Close()
				return err
			}
			if idx := n - 1 - age; idx >= 0 && idx < n {
				out.EventsSeriesByChannel[grp][idx] += count
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		// The previous period: the same number of buckets, ending where this
		// window starts, so index i of both series is "the same day of its week".
		rows, err = tx.Query(ctx, `
			select floor(extract(epoch from ($2::timestamptz - occurred_at)) / $3)::int as age, count(*)
			from events
			where occurred_at > $1 and occurred_at <= $2
			group by age`,
			prevSince, since, bucket)
		if err != nil {
			return err
		}
		for rows.Next() {
			var age, count int
			if err := rows.Scan(&age, &count); err != nil {
				rows.Close()
				return err
			}
			if idx := n - 1 - age; idx >= 0 && idx < n {
				out.EventsSeriesPrev[idx] += count
				out.EventsPrev += count
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		// Time to resolve: the median of (resolved_at - first_seen) over the
		// incidents resolved inside each window. The median rather than the
		// mean, so one case left open for a month does not speak for the rest.
		var cur, prev *float64
		var resolved int
		if err := tx.QueryRow(ctx, `
			select percentile_cont(0.5) within group (
			         order by extract(epoch from (resolved_at - first_seen)) / 3600.0)
			         filter (where resolved_at > $2),
			       percentile_cont(0.5) within group (
			         order by extract(epoch from (resolved_at - first_seen)) / 3600.0)
			         filter (where resolved_at <= $2),
			       count(*) filter (where resolved_at > $2)
			from incidents
			where status in ('resolved', 'closed') and resolved_at is not null
			  and resolved_at > $1 and resolved_at <= $3`,
			prevSince, since, now).Scan(&cur, &prev, &resolved); err != nil {
			return err
		}
		out.MTTRHours = roundHours(cur)
		out.MTTRHoursPrev = roundHours(prev)
		out.IncidentsResolved = resolved

		rows, err = tx.Query(ctx, `
			select floor(extract(epoch from ($2::timestamptz - resolved_at)) / $3)::int as age,
			       percentile_cont(0.5) within group (
			         order by extract(epoch from (resolved_at - first_seen)) / 3600.0)
			from incidents
			where status in ('resolved', 'closed') and resolved_at > $1 and resolved_at <= $2
			group by age`,
			since, now, bucket)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var age int
			var h *float64
			if err := rows.Scan(&age, &h); err != nil {
				return err
			}
			if idx := n - 1 - age; idx >= 0 && idx < n {
				out.MTTRSeries[idx] = roundHours(h)
			}
		}
		return rows.Err()
	})
}

// roundHours keeps one decimal: "18.4 h" is as precise as anyone reads it.
func roundHours(h *float64) *float64 {
	if h == nil {
		return nil
	}
	v := float64(int64(*h*10+0.5)) / 10
	if v < 0 {
		v = 0
	}
	return &v
}

// TopDestination is one place events tried to send data to (G5).
type TopDestination struct {
	// Channel is the event's channel token (usb, browser_upload, ...).
	Channel string `json:"channel"`
	// Kind is destination_kind (removable, personal, external, internal, ...).
	Kind string `json:"kind"`
	// Detail is destination_detail: the device model, domain or service.
	Detail string `json:"detail"`
	// Label is Detail, or Kind when the agent reported no detail.
	Label string `json:"label"`
	Count int    `json:"count"`
}

// TopDestinations groups the window's events by where they were going,
// biggest first. Events with no destination at all (a clipboard copy, a
// screenshot, a watched file changing) are left out: they did not try to go
// anywhere. total is every event with a destination in the window, so a
// screen can say what share the top rows cover.
func (db *DB) TopDestinations(ctx context.Context, tenantID uuid.UUID, since, now time.Time, limit int) (rows []TopDestination, total int, err error) {
	if limit <= 0 || limit > 50 {
		limit = 5
	}
	rows = []TopDestination{}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select count(*) from events
			where occurred_at > $1 and occurred_at <= $2
			  and (coalesce(destination_kind, '') <> '' or coalesce(destination_detail, '') <> '')`,
			since, now).Scan(&total); err != nil {
			return err
		}
		rs, err := tx.Query(ctx, `
			select channel, coalesce(destination_kind, ''), coalesce(destination_detail, ''), count(*)
			from events
			where occurred_at > $1 and occurred_at <= $2
			  and (coalesce(destination_kind, '') <> '' or coalesce(destination_detail, '') <> '')
			group by 1, 2, 3
			order by 4 desc, 1, 2, 3
			limit $3`,
			since, now, limit)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var d TopDestination
			if err := rs.Scan(&d.Channel, &d.Kind, &d.Detail, &d.Count); err != nil {
				return err
			}
			d.Label = d.Detail
			if d.Label == "" {
				d.Label = d.Kind
			}
			rows = append(rows, d)
		}
		return rs.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: top destinations: %w", err)
	}
	return rows, total, nil
}

// OSCapabilityRow is the enrolled fleet on one operating system (GA7).
type OSCapabilityRow struct {
	OS         string
	Devices    int
	ShimOK     int
	InEnforce  int
	Monitoring int
}

// EnforcementByOS counts the enrolled fleet -- not retired, not removed with
// the uninstall code -- per operating system, with how many reported an
// attached blocking hook and how many are set to each mode. Whether an OS
// can block without a hook is the API's to decide (coverage.CanBlockOn).
func (db *DB) EnforcementByOS(ctx context.Context, tenantID uuid.UUID) ([]OSCapabilityRow, error) {
	var out []OSCapabilityRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select lower(os), count(*),
			       count(*) filter (where health_shim_healthy),
			       count(*) filter (where mode = 'enforce'),
			       count(*) filter (where mode = 'monitor')
			from devices
			where retired_at is null and uninstalled_at is null
			group by 1
			order by 2 desc, 1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r OSCapabilityRow
			if err := rows.Scan(&r.OS, &r.Devices, &r.ShimOK, &r.InEnforce, &r.Monitoring); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: enforcement by os: %w", err)
	}
	return out, nil
}

// PostureCounts is what the posture score reads from the database beyond the
// fleet picture (home) and patch compliance (the patch service).
type PostureCounts struct {
	// PoliciesEnabled and PoliciesEnforcing: switched-on policies, and those
	// of them in the Enforce stage -- the Overview's "Policies enforcing",
	// which the posture then scales by the live devices in Enforce mode.
	PoliciesEnabled   int
	PoliciesEnforcing int
	// IncidentsOpen is every incident not resolved; IncidentsLate those past
	// their SLA -- the Overview's "Incidents within SLA".
	IncidentsOpen int
	IncidentsLate int
}

// PostureInputs reads PostureCounts in one round trip.
func (db *DB) PostureInputs(ctx context.Context, tenantID uuid.UUID, now time.Time) (PostureCounts, error) {
	var c PostureCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select (select count(*) from policies where enabled),
			       (select count(*) from policies where enabled and stage = 'enforce'),
			       (select count(*) from incidents where status not in ('resolved', 'closed')),
			       (select count(*) from incidents where status not in ('resolved', 'closed') and sla_due_at < $1)`,
			now).Scan(&c.PoliciesEnabled, &c.PoliciesEnforcing, &c.IncidentsOpen, &c.IncidentsLate)
	})
	if err != nil {
		return PostureCounts{}, fmt.Errorf("store: posture inputs: %w", err)
	}
	return c, nil
}

// PendingRequestsSeries is how many exception and approval requests were
// waiting for a decision at each of `points` moments a day apart, the last
// one now (GA5). Recomputed from the requests' own timestamps: a request was
// pending at t when it had been made by t and was not decided by t.
func (db *DB) PendingRequestsSeries(ctx context.Context, tenantID uuid.UUID, now time.Time, points int) ([]int, error) {
	if points <= 0 || points > 60 {
		points = 7
	}
	out := make([]int, points)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select g.i, (select count(*) from approval_requests a
			             where a.requested_at <= g.t
			               and (a.status = 'pending' or a.decided_at > g.t))
			from (select i, $1::timestamptz - make_interval(days => $2 - 1 - i) as t
			      from generate_series(0, $2 - 1) as i) g`,
			now, points)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i, n int
			if err := rows.Scan(&i, &n); err != nil {
				return err
			}
			if i >= 0 && i < points {
				out[i] = n
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending requests series: %w", err)
	}
	return out, nil
}

// PostureSnapshot is one tenant's posture score on one UTC day.
type PostureSnapshot struct {
	TenantID         uuid.UUID       `json:"-"`
	TakenOn          time.Time       `json:"taken_on"`
	TakenAt          time.Time       `json:"taken_at"`
	Score            int             `json:"score"`
	Factors          json.RawMessage `json:"factors"`
	DevicesProtected int             `json:"devices_protected"`
	DevicesFleet     int             `json:"devices_fleet"`
}

// PutPostureSnapshot records the day's score, or does nothing when the day
// already has one (the unique key decides, so every replica may try).
func (db *DB) PutPostureSnapshot(ctx context.Context, s PostureSnapshot) (taken bool, err error) {
	if len(s.Factors) == 0 {
		s.Factors = json.RawMessage(`[]`)
	}
	err = db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into posture_snapshots
			    (id, tenant_id, taken_on, score, factors, devices_protected, devices_fleet)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, taken_on) do nothing`,
			NewID(), s.TenantID, s.TakenOn, s.Score, s.Factors, s.DevicesProtected, s.DevicesFleet)
		if err != nil {
			return err
		}
		taken = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: put posture snapshot: %w", err)
	}
	return taken, nil
}

// PostureSnapshotsSince returns the tenant's snapshots from the given UTC
// date on, oldest first.
func (db *DB) PostureSnapshotsSince(ctx context.Context, tenantID uuid.UUID, from time.Time) ([]PostureSnapshot, error) {
	var out []PostureSnapshot
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, taken_on, taken_at, score, factors, devices_protected, devices_fleet
			from posture_snapshots
			where taken_on >= $1
			order by taken_on`, from)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s PostureSnapshot
			if err := rows.Scan(&s.TenantID, &s.TakenOn, &s.TakenAt, &s.Score, &s.Factors,
				&s.DevicesProtected, &s.DevicesFleet); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: posture snapshots: %w", err)
	}
	return out, nil
}

// TenantsNeedingPostureSnapshot lists the tenants with no snapshot for the
// date. System-scoped: the daily worker runs across every tenant, and this
// is the one place it does.
func (db *DB) TenantsNeedingPostureSnapshot(ctx context.Context, on time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.id from tenants t
			where not exists (
				select 1 from posture_snapshots s
				where s.tenant_id = t.id and s.taken_on = $1
			)
			order by t.id`, on)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}

// PersonRisk is one person's share of the window's incidents (G4).
type PersonRisk struct {
	// UserRef is the incidents' user reference as recorded; the API
	// pseudonymises it before it leaves the server.
	UserRef string
	// Score is the sum of risk_score over Incidents (see PeopleRisk).
	Score     int
	Incidents int
	// Events counts the window's events whose actor is UserRef.
	Events int
}

// PeopleRisk ranks the people behind the window's incidents, highest score
// first, ties by reference.
//
// The score is the sum of the risk scores of the person's incidents first
// seen in the window, leaving out incidents resolved as a false positive. It
// reads only what the product already holds -- incidents and events -- and
// nothing else about the person. Incidents with no user reference are not
// attributed to anyone.
func (db *DB) PeopleRisk(ctx context.Context, tenantID uuid.UUID, since, now time.Time, limit int) ([]PersonRisk, error) {
	if limit <= 0 || limit > 50 {
		limit = 5
	}
	out := []PersonRisk{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with inc as (
				select user_ref, sum(risk_score)::int as score, count(*)::int as n
				from incidents
				where first_seen > $1 and first_seen <= $2
				  and coalesce(user_ref, '') <> ''
				  and coalesce(resolution, '') <> 'false_positive'
				group by user_ref
				order by score desc, user_ref
				limit $3
			), ev as (
				select actor_user, count(*)::int as n
				from events
				where occurred_at > $1 and occurred_at <= $2
				  and actor_user in (select user_ref from inc)
				group by actor_user
			)
			select inc.user_ref, inc.score, inc.n, coalesce(ev.n, 0)
			from inc left join ev on ev.actor_user = inc.user_ref
			order by inc.score desc, inc.user_ref`,
			since, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PersonRisk
			if err := rows.Scan(&p.UserRef, &p.Score, &p.Incidents, &p.Events); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: people risk: %w", err)
	}
	return out, nil
}
