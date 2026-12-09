package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SIEMDestination is where a tenant's events are forwarded.
type SIEMDestination struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	URL      string    `json:"url"`
	MinRisk  int       `json:"min_risk"`
	Enabled  bool      `json:"enabled"`
	// Config is the non-secret settings a kind needs beyond its URL -- for
	// Sentinel, the directory, application, rule and streams. '{}' for the
	// kinds that need none.
	Config json.RawMessage `json:"config"`

	// SecretSealed never leaves the server and is omitted from JSON. A console
	// that could read back a webhook signing key would make the seal pointless.
	SecretSealed []byte `json:"-"`

	CursorAt time.Time  `json:"-"`
	CursorID *uuid.UUID `json:"-"`
	// IncidentCursorAt/ID is the incident counterpart, for kinds that also
	// take incidents (Sentinel).
	IncidentCursorAt time.Time  `json:"-"`
	IncidentCursorID *uuid.UUID `json:"-"`

	LastOKAt    *time.Time `json:"last_ok_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
	SentTotal   int64      `json:"sent_total"`

	CreatedAt time.Time `json:"created_at"`
}

const siemColumns = `id, tenant_id, name, kind, url, secret_sealed, min_risk, enabled,
	cursor_at, cursor_id, last_ok_at, coalesce(last_error, ''), last_error_at,
	sent_total, created_at, config, incident_cursor_at, incident_cursor_id`

func scanSIEM(row pgx.Row) (SIEMDestination, error) {
	var d SIEMDestination
	err := row.Scan(&d.ID, &d.TenantID, &d.Name, &d.Kind, &d.URL, &d.SecretSealed,
		&d.MinRisk, &d.Enabled, &d.CursorAt, &d.CursorID, &d.LastOKAt,
		&d.LastError, &d.LastErrorAt, &d.SentTotal, &d.CreatedAt,
		&d.Config, &d.IncidentCursorAt, &d.IncidentCursorID)
	return d, err
}

// PutSIEMDestination creates or replaces one by name.
//
// The cursor starts at now, not at the beginning of time. A newly configured
// destination that replayed six months of history would flood a SOC on its
// first minute and bury whatever they were actually watching.
func (db *DB) PutSIEMDestination(ctx context.Context, d SIEMDestination, by *uuid.UUID) (SIEMDestination, error) {
	if len(d.Config) == 0 {
		d.Config = json.RawMessage(`{}`)
	}
	err := db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into siem_destinations
				(id, tenant_id, name, kind, url, secret_sealed, min_risk, enabled, created_by, config)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			on conflict (tenant_id, name) do update
			set kind          = excluded.kind,
			    url           = excluded.url,
			    config        = excluded.config,
			    secret_sealed = coalesce(excluded.secret_sealed, siem_destinations.secret_sealed),
			    min_risk      = excluded.min_risk,
			    enabled       = excluded.enabled
			returning id, created_at`,
			NewID(), d.TenantID, d.Name, d.Kind, d.URL, d.SecretSealed,
			d.MinRisk, d.Enabled, by, d.Config,
		).Scan(&d.ID, &d.CreatedAt)
	})
	if err != nil {
		return SIEMDestination{}, fmt.Errorf("store: put siem destination: %w", err)
	}
	return d, nil
}

func (db *DB) ListSIEMDestinations(ctx context.Context, tenantID uuid.UUID) ([]SIEMDestination, error) {
	var out []SIEMDestination
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+siemColumns+` from siem_destinations order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanSIEM(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

func (db *DB) DeleteSIEMDestination(ctx context.Context, tenantID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from siem_destinations where name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// EnabledSIEMDestinations returns every tenant's live destinations.
//
// System-scoped: the forwarder is a background worker across all tenants, like
// the quarantine sweep and the rollout promoter.
func (db *DB) EnabledSIEMDestinations(ctx context.Context) ([]SIEMDestination, error) {
	var out []SIEMDestination
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select `+siemColumns+` from siem_destinations where enabled order by tenant_id, name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanSIEM(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// LeaseSIEMDestination claims a destination for one drain, or reports that
// somebody else holds it.
//
// The conditional UPDATE is the whole mechanism: Postgres serialises the two
// writers, the loser sees zero rows affected and skips the destination. Renewal
// is by the same statement on the next pass, since `leased_by = $2` makes the
// current holder able to re-take its own lease before it expires.
//
// ok is false when another replica holds it. That is a normal outcome, not an
// error -- it means the work is being done.
func (db *DB) LeaseSIEMDestination(ctx context.Context, tenantID, destID uuid.UUID,
	holder string, ttl time.Duration) (ok bool, cursorAt time.Time, cursorID *uuid.UUID, err error) {

	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Returning the cursor from inside the leasing statement, rather than
		// trusting the copy the caller read a moment ago: between the list and
		// the lease, the previous holder may have advanced it.
		row := tx.QueryRow(ctx, `
			update siem_destinations
			set leased_until = now() + $3::interval, leased_by = $2
			where id = $1
			  and (leased_until is null or leased_until < now() or leased_by = $2)
			returning cursor_at, cursor_id`,
			destID, holder, ttl.String())

		switch err := row.Scan(&cursorAt, &cursorID); {
		case err == pgx.ErrNoRows:
			return nil // held elsewhere
		case err != nil:
			return err
		}
		ok = true
		return nil
	})
	return ok, cursorAt, cursorID, err
}

// ReleaseSIEMDestination drops a lease early so another replica need not wait
// out the TTL. Best-effort: expiry is what makes the scheme correct.
func (db *DB) ReleaseSIEMDestination(ctx context.Context, tenantID, destID uuid.UUID, holder string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update siem_destinations
			set leased_until = null, leased_by = null
			where id = $1 and leased_by = $2`, destID, holder)
		return err
	})
}

// EventsAfter returns events a destination has not forwarded yet.
//
// Ordered on (received_at, id), and deliberately excluding anything newer than
// `lag`. Events carry no monotonic sequence, and `received_at` defaults to the
// transaction's start time -- so a transaction that started before the cursor
// and commits after it would be stepped over. The lag is the margin: an ingest
// transaction is a single short batch insert, and anything taking longer than
// this is already a failure somebody is looking at.
//
// The cost is stated rather than hidden: delivery is at-least-once for events
// whose transaction commits within the lag window, and a SIEM deduplicates the
// "at least" part.
func (db *DB) EventsAfter(ctx context.Context, tenantID uuid.UUID, after time.Time,
	afterID *uuid.UUID, lag time.Duration, limit int) ([]Event, error) {

	if limit <= 0 || limit > 1000 {
		limit = 250
	}

	var out []Event
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The claimed mailbox travels as its own column, coalesced like
		// actor_user. An add-in event that recorded only a claimed mailbox has
		// an empty actor_user and a set unverified_mailbox, so the two never
		// stand in for each other on this path.
		rows, err := tx.Query(ctx, `
			select id, event_id, device_id, incident_id, occurred_at, received_at,
			       channel, operation, coalesce(actor_user, ''), coalesce(object_path, ''),
			       coalesce(label, ''), matches, datasets, verdict, enforced, risk_score,
			       risk_factors,
			       coalesce(destination_kind, ''), coalesce(destination_detail, ''),
			       coalesce(destination_vid, ''), coalesce(destination_pid, ''),
			       coalesce(unverified_mailbox, ''),
			       coalesce(envelope_schema, 0), coalesce(correlation_id, ''), coalesce(severity, ''),
			       coalesce(source_component, ''), coalesce(os, ''), coalesce(os_version, ''),
			       provenance, coalesce(agent_version, ''), policy_version
			from events
			where (received_at, id) > ($1, coalesce($2::uuid, '00000000-0000-0000-0000-000000000000'::uuid))
			  and received_at <= now() - $3::interval
			order by received_at, id
			limit $4`,
			after, afterID, lag.String(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.ID, &e.EventID, &e.DeviceID, &e.IncidentID,
				&e.OccurredAt, &e.ReceivedAt, &e.Channel, &e.Operation, &e.ActorUser,
				&e.ObjectPath, &e.Label, &e.Matches, &e.Datasets, &e.Verdict, &e.Enforced,
				&e.RiskScore, &e.RiskFactors,
				&e.DestinationKind, &e.DestinationDetail,
				&e.DestinationVID, &e.DestinationPID, &e.UnverifiedMailbox,
				// The common envelope (PRD 50): a SIEM correlating our
				// events needs the action id, severity, source and OS as
				// much as the console does.
				&e.EnvelopeSchema, &e.CorrelationID, &e.Severity, &e.SourceComponent,
				&e.OS, &e.OSVersion, &e.Provenance, &e.AgentVersion,
				&e.PolicyVersion); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// ErrSIEMLeaseLost is returned when a drain can no longer record progress.
var ErrSIEMLeaseLost = errors.New("store: SIEM delivery lease is not held or has expired")

// Lock before testing the wall clock, so time spent waiting for the row
// cannot make an expired holder look valid. Both feeds share this lease.
const lockSIEMCursorLease = `
	with locked_lease as materialized (
		select leased_by, leased_until from siem_destinations where id = $1 for update
	)
`

const requireSIEMCursorLease = `
	where id = $1 and exists (
		select 1 from locked_lease where leased_by = $5 and leased_until > clock_timestamp()
	)`

// AdvanceSIEMCursor records progress and clears the failure state.
//
// The cursor moves to the last event actually handed to the sink -- not to
// "now". Anything the query did not return is still ahead of the cursor and is
// picked up on the next pass.
//
// stats, when given, is the delivered batch's timing; it is added to the
// destination's hourly delivery row (0221, GC8) in the same transaction, so
// a batch is counted exactly when its cursor move commits.
func (db *DB) AdvanceSIEMCursor(ctx context.Context, tenantID, destID uuid.UUID,
	at time.Time, id uuid.UUID, sent int, holder string, stats ...SIEMBatchStats) error {

	if holder == "" {
		return ErrSIEMLeaseLost
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, lockSIEMCursorLease+`
			update siem_destinations
			set cursor_at     = $2,
			    cursor_id     = $3,
			    sent_total    = sent_total + $4,
			    last_ok_at    = now(),
			    last_error    = null,
			    last_error_at = null
			`+requireSIEMCursorLease, destID, at, id, sent, holder)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSIEMLeaseLost
		}
		for _, st := range stats {
			if st.Sent <= 0 {
				continue
			}
			if _, err := tx.Exec(ctx, `
				insert into siem_delivery_hourly
					(tenant_id, destination_id, hour, sent, delayed, lag_sum_seconds, lag_max_seconds)
				values ($1, $2, date_trunc('hour', $3::timestamptz), $4, $5, $6, $7)
				on conflict (tenant_id, destination_id, hour) do update set
					sent            = siem_delivery_hourly.sent + excluded.sent,
					delayed         = siem_delivery_hourly.delayed + excluded.delayed,
					lag_sum_seconds = siem_delivery_hourly.lag_sum_seconds + excluded.lag_sum_seconds,
					lag_max_seconds = greatest(siem_delivery_hourly.lag_max_seconds, excluded.lag_max_seconds)`,
				tenantID, destID, st.At.UTC(), st.Sent, st.Delayed, st.LagSumSeconds, st.LagMaxSeconds); err != nil {
				return err
			}
		}
		return nil
	})
}

// SIEMDelayThreshold is how late an event may reach a SIEM and still count
// as on time in the delivery series.
const SIEMDelayThreshold = 5 * time.Minute

// SIEMBatchStats is one delivered batch's timing.
type SIEMBatchStats struct {
	At            time.Time
	Sent          int
	Delayed       int
	LagSumSeconds int64
	LagMaxSeconds int
}

// SIEMBatchTiming measures a batch of events delivered at now: each event's
// lag is the time from the server receiving it to now.
func SIEMBatchTiming(now time.Time, received []time.Time) SIEMBatchStats {
	st := SIEMBatchStats{At: now, Sent: len(received)}
	for _, at := range received {
		lag := now.Sub(at)
		if lag < 0 {
			lag = 0
		}
		secs := int(lag / time.Second)
		st.LagSumSeconds += int64(secs)
		if secs > st.LagMaxSeconds {
			st.LagMaxSeconds = secs
		}
		if lag > SIEMDelayThreshold {
			st.Delayed++
		}
	}
	return st
}

// SIEMDeliveryHour is one destination's deliveries in one hour.
type SIEMDeliveryHour struct {
	DestinationID uuid.UUID `json:"destination_id"`
	Hour          time.Time `json:"hour"`
	Sent          int       `json:"sent"`
	Delayed       int       `json:"delayed"`
	LagSumSeconds int64     `json:"lag_sum_seconds"`
	LagMaxSeconds int       `json:"lag_max_seconds"`
}

// SIEMDeliverySince reads every destination's hourly rows from since.
func (db *DB) SIEMDeliverySince(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]SIEMDeliveryHour, error) {
	out := []SIEMDeliveryHour{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select destination_id, hour, sent, delayed, lag_sum_seconds, lag_max_seconds
			from siem_delivery_hourly
			where hour >= date_trunc('hour', $1::timestamptz)
			order by hour, destination_id`, since.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h SIEMDeliveryHour
			if err := rows.Scan(&h.DestinationID, &h.Hour, &h.Sent, &h.Delayed, &h.LagSumSeconds, &h.LagMaxSeconds); err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: siem delivery: %w", err)
	}
	return out, nil
}

// RecordSIEMFailure stores why a delivery failed, for the console.
//
// The cursor is deliberately not advanced: the next pass retries the same
// events. A SIEM feed that drops events when the far end is down is worse than
// no feed, because the SOC believes it has coverage.
func (db *DB) RecordSIEMFailure(ctx context.Context, tenantID, destID uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update siem_destinations
			set last_error = $2, last_error_at = now()
			where id = $1`, destID, clip(reason, 500))
		return err
	})
}

// ClearSIEMFailure drops a recorded reason, for a pause that has ended with
// nothing new to deliver (a delivery clears it on its own).
func (db *DB) ClearSIEMFailure(ctx context.Context, tenantID, destID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update siem_destinations
			set last_error = null, last_error_at = null
			where id = $1`, destID)
		return err
	})
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// SIEMIncidentCursor reads where a destination's incident feed stands. Read
// after the lease is taken, for the reason LeaseSIEMDestination returns the
// event cursor from inside its own statement: the previous holder may have
// moved it.
func (db *DB) SIEMIncidentCursor(ctx context.Context, tenantID, destID uuid.UUID) (at time.Time, id *uuid.UUID, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select incident_cursor_at, incident_cursor_id from siem_destinations where id = $1`,
			destID).Scan(&at, &id)
	})
	return at, id, err
}

// ForwardedIncident is an incident as a SIEM receives it: its state at the
// moment it last changed. UpdatedAt is the cursor key.
type ForwardedIncident struct {
	Incident
	UpdatedAt time.Time `json:"updated_at"`
}

// IncidentsChangedAfter returns incidents that changed after the cursor, in
// (updated_at, id) order and no newer than lag -- the same ordering and the
// same margin EventsAfter uses, for the same reason: updated_at is a
// transaction's start time and a commit can land behind the cursor.
//
// An incident is sent each time it changes (opened, grew, assigned,
// escalated, resolved). A SIEM keeps the latest row per incident id; the
// history in between is what an analyst there filters on.
func (db *DB) IncidentsChangedAfter(ctx context.Context, tenantID uuid.UUID, after time.Time,
	afterID *uuid.UUID, lag time.Duration, limit int) ([]ForwardedIncident, error) {

	if limit <= 0 || limit > 1000 {
		limit = 250
	}
	var out []ForwardedIncident
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select i.id, i.status, i.resolution, i.severity, i.risk_score, coalesce(i.channel, ''),
			       i.device_id, coalesce(d.hostname, ''), coalesce(i.user_ref, ''), i.policy_id, i.policy_version,
			       i.first_seen, i.last_seen, i.event_count,
			       i.assigned_to, coalesce(a.email, ''),
			       i.resolved_at, i.sla_due_at, i.escalated_at,
			       coalesce(pol.name, ''),
			       array(select t.tag from incident_tags t
			             where t.tenant_id = i.tenant_id and t.incident_id = i.id order by t.tag),
			       i.updated_at
			from incidents i
			left join users a on a.id = i.assigned_to
			left join devices d on d.id = i.device_id
			left join policies pol on pol.id = i.policy_id
			where (i.updated_at, i.id) > ($1, coalesce($2::uuid, '00000000-0000-0000-0000-000000000000'::uuid))
			  and i.updated_at <= now() - $3::interval
			order by i.updated_at, i.id
			limit $4`,
			after, afterID, lag.String(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i ForwardedIncident
			if err := rows.Scan(&i.ID, &i.Status, &i.Resolution, &i.Severity, &i.RiskScore,
				&i.Channel, &i.DeviceID, &i.Hostname, &i.UserRef, &i.PolicyID, &i.PolicyVersion,
				&i.FirstSeen, &i.LastSeen, &i.EventCount,
				&i.AssignedTo, &i.AssignedEmail,
				&i.ResolvedAt, &i.SLADueAt, &i.EscalatedAt,
				&i.PolicyName, &i.Tags, &i.UpdatedAt); err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	return out, err
}

// AdvanceSIEMIncidentCursor records incident-feed progress. Counted into
// sent_total with the events, and clears the failure state the same way.
func (db *DB) AdvanceSIEMIncidentCursor(ctx context.Context, tenantID, destID uuid.UUID,
	at time.Time, id uuid.UUID, sent int, holder string) error {

	if holder == "" {
		return ErrSIEMLeaseLost
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, lockSIEMCursorLease+`
			update siem_destinations
			set incident_cursor_at = $2,
			    incident_cursor_id = $3,
			    sent_total    = sent_total + $4,
			    last_ok_at    = now(),
			    last_error    = null,
			    last_error_at = null
			`+requireSIEMCursorLease, destID, at, id, sent, holder)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSIEMLeaseLost
		}
		return nil
	})
}
