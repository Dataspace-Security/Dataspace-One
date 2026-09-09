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

// IncomingEvent is one report from an agent, already validated.
//
// The device is not a field an agent supplies: it comes from the client
// certificate, and the ingest layer fills it in here.
type IncomingEvent struct {
	EventID    string
	DeviceID   uuid.UUID
	OccurredAt time.Time

	Channel   string
	Operation string

	ActorUser    string
	ActorProcess string

	ObjectPath   string
	ObjectSize   int64
	ObjectSHA256 string
	DetectedType string

	DestinationKind   string
	DestinationDetail string

	Label      string
	Confidence float64
	Matches    json.RawMessage

	Verdict       string
	PolicyID      *uuid.UUID
	PolicyVersion *int
	Enforced      bool

	AgentVersion string
	Evidence     []byte

	// DedupeKey groups events into one incident. Computed by the ingest layer.
	DedupeKey string
	Severity  string
	// Incident is only created for events that warrant one.
	CreateIncident bool
}

// ScoreFunc computes a risk score once the incident's running event count is
// known. It runs inside the ingest transaction, so volume is reflected in the
// score of the event that pushed the count over a threshold.
type ScoreFunc func(eventCount int) int

// IngestResult reports what happened to one event.
type IngestResult struct {
	Accepted   bool
	Duplicate  bool
	EventUUID  uuid.UUID
	IncidentID *uuid.UUID
	RiskScore  int
	// Reopened is true when this event revived an incident an analyst had
	// already resolved -- which is worth surfacing loudly.
	Reopened bool
}

// IngestEvent stores one event and correlates it into an incident.
//
// The whole sequence is one transaction, and the order is what makes retries
// safe:
//
//  1. Insert the event, ON CONFLICT DO NOTHING on (tenant_id, event_id). If the
//     agent has sent this event before, nothing else happens -- crucially, the
//     incident's event count is not incremented again. Agents retry
//     aggressively by design, and a count that inflates on every retry would
//     make volume-based risk scoring meaningless.
//  2. Correlate into an incident, taking the running count.
//  3. Score, using that count.
//  4. Attach the incident and score to the event.
func (db *DB) IngestEvent(ctx context.Context, tenantID uuid.UUID, ev IncomingEvent, score ScoreFunc) (IngestResult, error) {
	var res IngestResult

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		matches := ev.Matches
		if len(matches) == 0 {
			matches = json.RawMessage("{}")
		}

		eventUUID := NewID()
		err := tx.QueryRow(ctx, `
			insert into events (
				id, tenant_id, event_id, device_id, occurred_at, channel, operation,
				actor_user, actor_process, object_path, object_size, object_sha256,
				detected_type, destination_kind, destination_detail, label, confidence,
				matches, verdict, policy_id, policy_version, enforced, agent_version, evidence)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
			        $16, $17, $18, $19, $20, $21, $22, $23, $24)
			on conflict (tenant_id, event_id) do nothing
			returning id`,
			eventUUID, tenantID, ev.EventID, ev.DeviceID, ev.OccurredAt, ev.Channel, ev.Operation,
			nullable(ev.ActorUser), nullable(ev.ActorProcess), nullable(ev.ObjectPath),
			ev.ObjectSize, nullable(ev.ObjectSHA256), nullable(ev.DetectedType),
			nullable(ev.DestinationKind), nullable(ev.DestinationDetail),
			nullable(ev.Label), ev.Confidence, matches, ev.Verdict, ev.PolicyID,
			ev.PolicyVersion, ev.Enforced, nullable(ev.AgentVersion), ev.Evidence,
		).Scan(&res.EventUUID)

		if errors.Is(err, pgx.ErrNoRows) {
			// Already ingested. Idempotent by construction.
			res.Duplicate = true
			return nil
		}
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		res.Accepted = true

		if !ev.CreateIncident {
			return nil
		}

		incidentID, count, reopened, err := correlateIncident(ctx, tx, tenantID, ev)
		if err != nil {
			return err
		}
		res.IncidentID, res.Reopened = &incidentID, reopened

		if score != nil {
			res.RiskScore = score(count)
		}

		if _, err := tx.Exec(ctx,
			`update events set incident_id = $2, risk_score = $3 where id = $1`,
			res.EventUUID, incidentID, res.RiskScore); err != nil {
			return fmt.Errorf("attach event to incident: %w", err)
		}

		// An incident carries the highest score any of its events reached: a
		// burst that escalates should not be de-escalated by a quiet tail.
		if _, err := tx.Exec(ctx,
			`update incidents set risk_score = greatest(risk_score, $2), updated_at = now()
			 where id = $1`, incidentID, res.RiskScore); err != nil {
			return fmt.Errorf("update incident score: %w", err)
		}
		return nil
	})

	return res, err
}

// correlateIncident finds or creates the incident for an event and returns its
// id, its running event count, and whether this revived a resolved incident.
//
// The upsert reopens a resolved incident rather than silently incrementing it.
// "The thing you closed is happening again" is a different signal from "a new
// thing is happening", and an analyst needs to see it.
func correlateIncident(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, ev IncomingEvent) (uuid.UUID, int, bool, error) {
	var (
		id       uuid.UUID
		count    int
		reopened bool
	)
	severity := ev.Severity
	if severity == "" {
		severity = "medium"
	}

	// The prior CTE reads the incident's status as it was before this statement.
	// RETURNING on an upsert only ever sees post-update values, so asking it
	// whether the status *was* resolved would always answer no -- the SET clause
	// has already changed it. Every part of a statement sees the same snapshot,
	// so the CTE gives the honest before-picture.
	err := tx.QueryRow(ctx, `
		with prior as (
			select status from incidents where dedupe_key = $3
		), upserted as (
			insert into incidents (
				id, tenant_id, dedupe_key, severity, channel, device_id, user_ref,
				policy_id, policy_version, first_seen, last_seen, event_count)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, 1)
			on conflict (tenant_id, dedupe_key) do update
			set last_seen   = greatest(incidents.last_seen, excluded.last_seen),
			    first_seen  = least(incidents.first_seen, excluded.first_seen),
			    event_count = incidents.event_count + 1,
			    status      = case when incidents.status = 'resolved' then 'new' else incidents.status end,
			    resolution  = case when incidents.status = 'resolved' then null else incidents.resolution end,
			    updated_at  = now()
			returning id, event_count
		)
		select upserted.id, upserted.event_count,
		       coalesce((select status from prior) = 'resolved', false)
		from upserted`,
		NewID(), tenantID, ev.DedupeKey, severity, ev.Channel, ev.DeviceID,
		nullable(ev.ActorUser), ev.PolicyID, ev.PolicyVersion, ev.OccurredAt,
	).Scan(&id, &count, &reopened)
	if err != nil {
		return uuid.Nil, 0, false, fmt.Errorf("correlate incident: %w", err)
	}
	return id, count, reopened, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// --- Reads ----------------------------------------------------------------

type Event struct {
	ID         uuid.UUID       `json:"id"`
	EventID    string          `json:"event_id"`
	DeviceID   uuid.UUID       `json:"device_id"`
	IncidentID *uuid.UUID      `json:"incident_id,omitempty"`
	OccurredAt time.Time       `json:"occurred_at"`
	ReceivedAt time.Time       `json:"received_at"`
	Channel    string          `json:"channel"`
	Operation  string          `json:"operation"`
	ActorUser  string          `json:"actor_user,omitempty"`
	ObjectPath string          `json:"object_path,omitempty"`
	Label      string          `json:"label,omitempty"`
	Matches    json.RawMessage `json:"matches"`
	Verdict    string          `json:"verdict"`
	Enforced   bool            `json:"enforced"`
	RiskScore  int             `json:"risk_score"`
}

type EventFilter struct {
	DeviceID   *uuid.UUID
	IncidentID *uuid.UUID
	Since      *time.Time
	Limit      int
}

// ListEvents returns recent events, newest first.
//
// Note the columns that are absent: evidence is never returned by this path.
// Reading match evidence is a separate, separately permissioned operation,
// because plenty of analysts should see that Aadhaar data moved without being
// able to see any of it.
func (db *DB) ListEvents(ctx context.Context, tenantID uuid.UUID, f EventFilter) ([]Event, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	var out []Event
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, event_id, device_id, incident_id, occurred_at, received_at,
			       channel, operation, coalesce(actor_user, ''), coalesce(object_path, ''),
			       coalesce(label, ''), matches, verdict, enforced, risk_score
			from events
			where ($1::uuid is null or device_id = $1)
			  and ($2::uuid is null or incident_id = $2)
			  and ($3::timestamptz is null or occurred_at >= $3)
			order by occurred_at desc
			limit $4`,
			f.DeviceID, f.IncidentID, f.Since, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.ID, &e.EventID, &e.DeviceID, &e.IncidentID,
				&e.OccurredAt, &e.ReceivedAt, &e.Channel, &e.Operation, &e.ActorUser,
				&e.ObjectPath, &e.Label, &e.Matches, &e.Verdict, &e.Enforced,
				&e.RiskScore); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

type Incident struct {
	ID            uuid.UUID  `json:"id"`
	Status        string     `json:"status"`
	Resolution    *string    `json:"resolution,omitempty"`
	Severity      string     `json:"severity"`
	RiskScore     int        `json:"risk_score"`
	Channel       string     `json:"channel,omitempty"`
	DeviceID      *uuid.UUID `json:"device_id,omitempty"`
	UserRef       string     `json:"user_ref,omitempty"`
	PolicyID      *uuid.UUID `json:"policy_id,omitempty"`
	PolicyVersion *int       `json:"policy_version,omitempty"`
	FirstSeen     time.Time  `json:"first_seen"`
	LastSeen      time.Time  `json:"last_seen"`
	EventCount    int        `json:"event_count"`
}

func (db *DB) ListIncidents(ctx context.Context, tenantID uuid.UUID, status string, limit int) ([]Incident, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	var out []Incident
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, status, resolution, severity, risk_score, coalesce(channel, ''),
			       device_id, coalesce(user_ref, ''), policy_id, policy_version,
			       first_seen, last_seen, event_count
			from incidents
			where ($1 = '' or status = $1)
			order by risk_score desc, last_seen desc
			limit $2`, status, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var i Incident
			if err := rows.Scan(&i.ID, &i.Status, &i.Resolution, &i.Severity, &i.RiskScore,
				&i.Channel, &i.DeviceID, &i.UserRef, &i.PolicyID, &i.PolicyVersion,
				&i.FirstSeen, &i.LastSeen, &i.EventCount); err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	return out, err
}

// ResolveIncident closes an incident with an analyst's verdict.
func (db *DB) ResolveIncident(ctx context.Context, tenantID, incidentID uuid.UUID, resolution string, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update incidents
			set status = 'resolved', resolution = $2, assigned_to = $3, updated_at = now()
			where id = $1`, incidentID, resolution, by)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
