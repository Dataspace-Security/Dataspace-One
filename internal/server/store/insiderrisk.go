package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Insider-risk indicators (0552, PRD 4 and 5): repeat offenders,
// cross-channel chains, anomaly detections and timelines. Rule 23: these are
// indicators for a person to review. Nothing in this file changes what the
// product does to anyone.

// InsiderRiskSettings is the tenant's thresholds.
type InsiderRiskSettings struct {
	RepeatWindowDays       int        `json:"repeat_window_days"`
	RepeatThreshold        int        `json:"repeat_threshold"`
	CorrelationWindowHours int        `json:"correlation_window_hours"`
	AnomalyMultiplier      float64    `json:"anomaly_multiplier"`
	AnomalyMinCount        int        `json:"anomaly_min_count"`
	UpdatedAt              *time.Time `json:"updated_at,omitempty"`
}

// DefaultInsiderRiskSettings mirrors 0552's defaults.
func DefaultInsiderRiskSettings() InsiderRiskSettings {
	return InsiderRiskSettings{RepeatWindowDays: 30, RepeatThreshold: 3, CorrelationWindowHours: 72,
		AnomalyMultiplier: 3, AnomalyMinCount: 20}
}

// GetInsiderRiskSettings reads the settings, or the defaults.
func (db *DB) GetInsiderRiskSettings(ctx context.Context, tenantID uuid.UUID) (InsiderRiskSettings, error) {
	s := DefaultInsiderRiskSettings()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select repeat_window_days, repeat_threshold, correlation_window_hours,
			       anomaly_multiplier::float8, anomaly_min_count, updated_at
			from insider_risk_settings`).Scan(&s.RepeatWindowDays, &s.RepeatThreshold,
			&s.CorrelationWindowHours, &s.AnomalyMultiplier, &s.AnomalyMinCount, &s.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return s, err
}

// PutInsiderRiskSettings stores the settings; the caller validated them.
func (db *DB) PutInsiderRiskSettings(ctx context.Context, tenantID uuid.UUID, s InsiderRiskSettings, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into insider_risk_settings (tenant_id, repeat_window_days, repeat_threshold,
				correlation_window_hours, anomaly_multiplier, anomaly_min_count, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, now())
			on conflict (tenant_id) do update set
				repeat_window_days = excluded.repeat_window_days, repeat_threshold = excluded.repeat_threshold,
				correlation_window_hours = excluded.correlation_window_hours,
				anomaly_multiplier = excluded.anomaly_multiplier, anomaly_min_count = excluded.anomaly_min_count,
				updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, s.RepeatWindowDays, s.RepeatThreshold, s.CorrelationWindowHours,
			s.AnomalyMultiplier, s.AnomalyMinCount, by)
		return err
	})
}

// RepeatOffender is one person whose incidents over the window reached the
// threshold. Incidents resolved as a false positive do not count: a rule that
// misfired on someone is not a pattern of theirs.
type RepeatOffender struct {
	UserRef          string    `json:"user_ref"`
	Incidents        int       `json:"incidents"`
	Channels         []string  `json:"channels"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	LatestIncidentID uuid.UUID `json:"latest_incident_id"`
}

const repeatCounted = `user_ref is not null and user_ref <> ''
	and coalesce(resolution, '') <> 'false_positive' and first_seen >= $1`

// RepeatOffenders lists the people over the threshold, most incidents first.
func (db *DB) RepeatOffenders(ctx context.Context, tenantID uuid.UUID, since time.Time, threshold, limit int) ([]RepeatOffender, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []RepeatOffender{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select user_ref, count(*)::int,
			       array_remove(array_agg(distinct channel), null),
			       min(first_seen), max(last_seen),
			       (array_agg(id order by first_seen desc))[1]
			from incidents
			where `+repeatCounted+`
			group by user_ref
			having count(*) >= $2
			order by count(*) desc, max(last_seen) desc
			limit $3`, since, threshold, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x RepeatOffender
			if err := rows.Scan(&x.UserRef, &x.Incidents, &x.Channels, &x.FirstSeen, &x.LastSeen, &x.LatestIncidentID); err != nil {
				return err
			}
			if x.Channels == nil {
				x.Channels = []string{}
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// RepeatOffenderSet reports which of refs are over the threshold.
func (db *DB) RepeatOffenderSet(ctx context.Context, tenantID uuid.UUID, refs []string, since time.Time, threshold int) (map[string]int, error) {
	out := map[string]int{}
	if len(refs) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select user_ref, count(*)::int from incidents
			where `+repeatCounted+` and user_ref = any($3)
			group by user_ref having count(*) >= $2`, since, threshold, refs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref string
			var n int
			if err := rows.Scan(&ref, &n); err != nil {
				return err
			}
			out[ref] = n
		}
		return rows.Err()
	})
	return out, err
}

// IncidentCountForUser counts one person's incidents since a time, for the
// repeat-offender factor at ingest.
func (db *DB) IncidentCountForUser(ctx context.Context, tenantID uuid.UUID, userRef string, since time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*)::int from incidents where `+repeatCounted+` and user_ref = $2`,
			since, userRef).Scan(&n)
	})
	return n, err
}

// ChainIncident is one incident in a cross-channel chain.
type ChainIncident struct {
	ID        uuid.UUID `json:"id"`
	Number    int64     `json:"number,omitempty"`
	Channel   string    `json:"channel"`
	UserRef   string    `json:"user_ref"`
	RiskScore int       `json:"risk_score"`
	Status    string    `json:"status"`
	FirstSeen time.Time `json:"first_seen"`
	// Link is why it is in the chain: "same_person", "same_file" or both.
	SamePerson bool `json:"same_person"`
	SameFile   bool `json:"same_file"`
}

// ChainStep is one event in a file's path across channels.
type ChainStep struct {
	EventID    uuid.UUID  `json:"event_id"`
	OccurredAt time.Time  `json:"occurred_at"`
	Channel    string     `json:"channel"`
	Operation  string     `json:"operation"`
	Hostname   string     `json:"hostname"`
	UserRef    string     `json:"user_ref"`
	ObjectPath string     `json:"object_path"`
	SHA256     string     `json:"sha256"`
	Verdict    string     `json:"verdict"`
	IncidentID *uuid.UUID `json:"incident_id,omitempty"`
}

// IncidentChain links an incident to others for the same person or the same
// file (by content hash) on other channels within window of it, and lists
// the file's own steps across channels. Ordered in time.
func (db *DB) IncidentChain(ctx context.Context, tenantID uuid.UUID, inc Incident, window time.Duration) ([]ChainIncident, []ChainStep, error) {
	from, to := inc.FirstSeen.Add(-window), inc.LastSeen.Add(window)
	incidents := []ChainIncident{}
	steps := []ChainStep{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with hashes as (
				select distinct object_sha256 as h from events
				where incident_id = $1 and object_sha256 is not null and object_sha256 <> ''
			), by_file as (
				select distinct e.incident_id as id from events e
				where e.object_sha256 in (select h from hashes) and e.incident_id is not null
				  and e.occurred_at between $3 and $4
			)
			select i.id, coalesce(i.number, 0), coalesce(i.channel, ''), coalesce(i.user_ref, ''), i.risk_score,
			       i.status, i.first_seen,
			       coalesce(i.user_ref, '') = $2 and $2 <> '',
			       i.id in (select id from by_file)
			from incidents i
			where (i.id in (select id from by_file)
			       or ($2 <> '' and i.user_ref = $2 and i.first_seen between $3 and $4))
			order by i.first_seen, i.id
			limit 200`, inc.ID, inc.UserRef, from, to)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c ChainIncident
			if err := rows.Scan(&c.ID, &c.Number, &c.Channel, &c.UserRef, &c.RiskScore, &c.Status, &c.FirstSeen,
				&c.SamePerson, &c.SameFile); err != nil {
				rows.Close()
				return err
			}
			incidents = append(incidents, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		srows, err := tx.Query(ctx, `
			select e.id, e.occurred_at, e.channel, e.operation, coalesce(d.hostname, ''), coalesce(e.actor_user, ''),
			       coalesce(e.object_path, ''), e.object_sha256, e.verdict, e.incident_id
			from events e
			left join devices d on d.id = e.device_id
			where e.object_sha256 in (
				select distinct object_sha256 from events
				where incident_id = $1 and object_sha256 is not null and object_sha256 <> '')
			  and e.occurred_at between $2 and $3
			order by e.occurred_at, e.id
			limit 200`, inc.ID, from, to)
		if err != nil {
			return err
		}
		defer srows.Close()
		for srows.Next() {
			var st ChainStep
			if err := srows.Scan(&st.EventID, &st.OccurredAt, &st.Channel, &st.Operation, &st.Hostname, &st.UserRef,
				&st.ObjectPath, &st.SHA256, &st.Verdict, &st.IncidentID); err != nil {
				return err
			}
			steps = append(steps, st)
		}
		return srows.Err()
	})
	return incidents, steps, err
}

// TimelineEntry is one item on a person's or a file's timeline.
type TimelineEntry struct {
	At         time.Time  `json:"at"`
	Kind       string     `json:"kind"` // event, incident, anomaly
	Channel    string     `json:"channel,omitempty"`
	Operation  string     `json:"operation,omitempty"`
	Hostname   string     `json:"hostname,omitempty"`
	UserRef    string     `json:"user_ref,omitempty"`
	ObjectPath string     `json:"object_path,omitempty"`
	SHA256     string     `json:"sha256,omitempty"`
	Verdict    string     `json:"verdict,omitempty"`
	Label      string     `json:"label,omitempty"`
	RiskScore  int        `json:"risk_score,omitempty"`
	Detector   string     `json:"detector,omitempty"`
	Status     string     `json:"status,omitempty"`
	ID         uuid.UUID  `json:"id"`
	IncidentID *uuid.UUID `json:"incident_id,omitempty"`
}

// PersonTimeline is one person's events, incidents and anomaly indicators
// since a time, newest first.
func (db *DB) PersonTimeline(ctx context.Context, tenantID uuid.UUID, userRef string, since time.Time, limit int) ([]TimelineEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	out := []TimelineEntry{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			(select e.occurred_at, 'event', e.channel, e.operation, coalesce(d.hostname, ''), coalesce(e.actor_user, ''),
			        coalesce(e.object_path, ''), coalesce(e.object_sha256, ''), e.verdict, coalesce(e.label, ''),
			        e.risk_score, '', '', e.id, e.incident_id
			 from events e left join devices d on d.id = e.device_id
			 where e.actor_user = $1 and e.occurred_at >= $2
			 order by e.occurred_at desc limit $3)
			union all
			(select i.first_seen, 'incident', coalesce(i.channel, ''), '', coalesce(d.hostname, ''), coalesce(i.user_ref, ''),
			        '', '', '', '', i.risk_score, '', i.status, i.id, i.id
			 from incidents i left join devices d on d.id = i.device_id
			 where i.user_ref = $1 and i.first_seen >= $2
			 order by i.first_seen desc limit $3)
			union all
			(select a.day::timestamptz, 'anomaly', '', '', '', a.user_ref, '', '', '', '', 0, a.detector, a.status, a.id, null::uuid
			 from risk_anomalies a
			 where a.user_ref = $1 and a.day >= $2::date
			 order by a.day desc limit $3)
			order by 1 desc
			limit $3`, userRef, since, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		return scanTimeline(rows, &out)
	})
	return out, err
}

// FileTimeline is every event for one file's content hash, across devices,
// people and channels, newest first.
func (db *DB) FileTimeline(ctx context.Context, tenantID uuid.UUID, sha256 string, limit int) ([]TimelineEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	out := []TimelineEntry{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select e.occurred_at, 'event', e.channel, e.operation, coalesce(d.hostname, ''), coalesce(e.actor_user, ''),
			       coalesce(e.object_path, ''), coalesce(e.object_sha256, ''), e.verdict, coalesce(e.label, ''),
			       e.risk_score, '', '', e.id, e.incident_id
			from events e left join devices d on d.id = e.device_id
			where e.object_sha256 = $1
			order by e.occurred_at desc
			limit $2`, sha256, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		return scanTimeline(rows, &out)
	})
	return out, err
}

func scanTimeline(rows pgx.Rows, out *[]TimelineEntry) error {
	for rows.Next() {
		var t TimelineEntry
		if err := rows.Scan(&t.At, &t.Kind, &t.Channel, &t.Operation, &t.Hostname, &t.UserRef, &t.ObjectPath,
			&t.SHA256, &t.Verdict, &t.Label, &t.RiskScore, &t.Detector, &t.Status, &t.ID, &t.IncidentID); err != nil {
			return err
		}
		*out = append(*out, t)
	}
	return rows.Err()
}

// FirstFileHash is the first content hash on an incident's events, for the
// file timeline reached from an incident.
func (db *DB) FirstFileHash(ctx context.Context, tenantID, incidentID uuid.UUID) (string, error) {
	var h string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select object_sha256 from events
			where incident_id = $1 and object_sha256 is not null and object_sha256 <> ''
			order by occurred_at limit 1`, incidentID).Scan(&h)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return h, err
}

// ActivityDay is one person's value for one detector on one UTC day.
type ActivityDay struct {
	UserRef  string
	Detector string
	Day      time.Time
	Value    float64
}

// DetectorActivity returns every person's daily values for each anomaly
// detector from since (inclusive) to until (exclusive), by the day the
// server received each event -- a skewed endpoint clock cannot move an event
// between days. The predicates are the detectors' definitions; see
// risk.Detectors for what each means in words.
func (db *DB) DetectorActivity(ctx context.Context, tenantID uuid.UUID, since, until time.Time) ([]ActivityDay, error) {
	var out []ActivityDay
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with e as (
				select actor_user, date_trunc('day', received_at at time zone 'UTC') as day, channel, operation,
				       coalesce(object_size, 0) as size, lower(coalesce(object_path, '')) as path
				from events
				where received_at >= $1 and received_at < $2 and actor_user is not null and actor_user <> ''
				  -- occurred_at bounds the partitions and the index; a day
				  -- of agent clock skew either way is allowed for.
				  and occurred_at >= $1 - interval '1 day' and occurred_at < $2 + interval '1 day'
			)
			select actor_user, 'bulk_copy', day, count(*)::float8 from e
			where operation in ('copy', 'file_copy', 'write')
			  and channel in ('usb', 'removable', 'network_share', 'archive', 'cloud_sync', 'bluetooth')
			group by actor_user, day
			union all
			select actor_user, 'usb_volume', day, sum(size)::float8 / 1048576 from e
			where channel in ('usb', 'removable')
			group by actor_user, day
			union all
			select actor_user, 'printing', day, count(*)::float8 from e
			where channel = 'print' or operation = 'print_job'
			group by actor_user, day
			union all
			select actor_user, 'downloads', day, count(*)::float8 from e
			where operation = 'download'
			   or (channel in ('file', 'cloud_sync') and (path like '%/downloads/%' or path like '%\downloads\%'))
			group by actor_user, day`, since, until)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a ActivityDay
			if err := rows.Scan(&a.UserRef, &a.Detector, &a.Day, &a.Value); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// RiskAnomaly is one detector firing for one person on one day.
type RiskAnomaly struct {
	ID         uuid.UUID  `json:"id"`
	Detector   string     `json:"detector"`
	UserRef    string     `json:"user_ref"`
	Day        time.Time  `json:"day"`
	Observed   float64    `json:"observed"`
	Baseline   float64    `json:"baseline"`
	Unit       string     `json:"unit"`
	Status     string     `json:"status"`
	ReviewedBy string     `json:"reviewed_by,omitempty"`
	ReviewedAt *time.Time `json:"reviewed_at,omitempty"`
	ReviewNote string     `json:"review_note,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// UpsertAnomaly records a detection. A rerun for the same day updates the
// numbers but never reopens one a person already reviewed. created reports a
// new row.
func (db *DB) UpsertAnomaly(ctx context.Context, tenantID uuid.UUID, a RiskAnomaly) (bool, error) {
	var created bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into risk_anomalies (id, tenant_id, detector, user_ref, day, observed, baseline, unit)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (tenant_id, detector, user_ref, day) do update
				set observed = excluded.observed, baseline = excluded.baseline
			returning (xmax = 0)`, NewID(), tenantID, a.Detector, a.UserRef, a.Day, a.Observed, a.Baseline, a.Unit).Scan(&created)
	})
	return created, err
}

// ListAnomalies returns detections, newest first, by status when given.
func (db *DB) ListAnomalies(ctx context.Context, tenantID uuid.UUID, status string, limit int) ([]RiskAnomaly, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out := []RiskAnomaly{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select a.id, a.detector, a.user_ref, a.day::timestamptz, a.observed, a.baseline, a.unit, a.status,
			       coalesce(u.email, ''), a.reviewed_at, coalesce(a.review_note, ''), a.created_at
			from risk_anomalies a left join users u on u.id = a.reviewed_by
			where ($1 = '' or a.status = $1)
			order by a.day desc, a.observed desc, a.id
			limit $2`, status, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x RiskAnomaly
			if err := rows.Scan(&x.ID, &x.Detector, &x.UserRef, &x.Day, &x.Observed, &x.Baseline, &x.Unit, &x.Status,
				&x.ReviewedBy, &x.ReviewedAt, &x.ReviewNote, &x.CreatedAt); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// GetAnomaly reads one detection.
func (db *DB) GetAnomaly(ctx context.Context, tenantID, id uuid.UUID) (RiskAnomaly, error) {
	var x RiskAnomaly
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select a.id, a.detector, a.user_ref, a.day::timestamptz, a.observed, a.baseline, a.unit, a.status,
			       coalesce(u.email, ''), a.reviewed_at, coalesce(a.review_note, ''), a.created_at
			from risk_anomalies a left join users u on u.id = a.reviewed_by
			where a.id = $1`, id).Scan(&x.ID, &x.Detector, &x.UserRef, &x.Day, &x.Observed, &x.Baseline, &x.Unit,
			&x.Status, &x.ReviewedBy, &x.ReviewedAt, &x.ReviewNote, &x.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return x, ErrAnomalyNotFound
	}
	return x, err
}

// ErrAnomalyNotFound is an id the tenant does not have.
var ErrAnomalyNotFound = errors.New("store: no such indicator")

// ReviewAnomaly records a person's review: reviewed (looked at, kept on
// record) or dismissed (nothing in it). Either way a human looked.
func (db *DB) ReviewAnomaly(ctx context.Context, tenantID, id, by uuid.UUID, status, note string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update risk_anomalies set status = $2, reviewed_by = $3, reviewed_at = now(), review_note = nullif($4, '')
			where id = $1`, id, status, by, clip(note, 1000))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAnomalyNotFound
		}
		return nil
	})
}

// TenantsWithRecentEvents lists tenants with a device that checked in since
// a time -- the ones that can have new events: the anomaly sweep's fan-out,
// naming nothing else. Read from devices, not the (large, partitioned)
// events table.
func (db *DB) TenantsWithRecentEvents(ctx context.Context, since time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct tenant_id from devices where last_seen_at >= $1`, since)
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
