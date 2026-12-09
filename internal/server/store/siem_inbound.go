package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SIEMAlert is a detection a SIEM or SOAR sends in (POST
// /api/v1/siem/inbound/{name}, type "alert"). It becomes an incident keyed by
// the destination and the SIEM's own id, so sending the same alert again
// counts it on the same incident instead of opening another.
type SIEMAlert struct {
	Destination string
	ExternalID  string
	Severity    string
	UserRef     string
	DeviceID    *uuid.UUID
	At          time.Time
}

// SIEMAlertChannel is the incidents.channel an inbound SIEM alert carries.
const SIEMAlertChannel = "siem"

// SIEMAlertResult says what an alert did to its incident.
type SIEMAlertResult struct {
	ID       uuid.UUID
	Created  bool
	Reopened bool
}

// UpsertSIEMAlertIncident opens, or counts again, the incident for one SIEM
// alert. A resolved incident the same alert arrives on again is reopened
// exactly as correlateIncident reopens one for an event: resolution and the
// false-positive fields cleared, a fresh SLA clock, and the escalation and
// auto-ticket marks reset. Severity only rises on a repeat.
func (db *DB) UpsertSIEMAlertIncident(ctx context.Context, tenantID uuid.UUID, a SIEMAlert) (SIEMAlertResult, error) {
	var res SIEMAlertResult
	severity := a.Severity
	if severity == "" {
		severity = "medium"
	}
	at := a.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	// The destination name cannot hold ':' (0012's check), so the first ':'
	// after it ends it and the key is unambiguous.
	dedupe := "siem:" + a.Destination + ":" + a.ExternalID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		hours, err := slaHoursIn(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			with prior as (
				select status from incidents where dedupe_key = $3
			), upserted as (
				insert into incidents (id, tenant_id, dedupe_key, severity, channel, device_id, user_ref,
				                       first_seen, last_seen, event_count, sla_due_at)
				values ($1, $2, $3, $4, $5, $6, nullif($7, ''), $8, $8, 1, $9)
				on conflict (tenant_id, dedupe_key) do update set
					last_seen    = greatest(incidents.last_seen, excluded.last_seen),
					event_count  = incidents.event_count + 1,
					severity     = case when `+severityRank("excluded.severity")+` > `+severityRank("incidents.severity")+`
					                    then excluded.severity else incidents.severity end,
					device_id    = coalesce(excluded.device_id, incidents.device_id),
					user_ref     = coalesce(excluded.user_ref, incidents.user_ref),
					status       = case when incidents.status in ('resolved', 'closed') then 'new' else incidents.status end,
					resolution   = case when incidents.status in ('resolved', 'closed') then null else incidents.resolution end,
					resolved_by  = case when incidents.status in ('resolved', 'closed') then null else incidents.resolved_by end,
					resolved_at  = case when incidents.status in ('resolved', 'closed') then null else incidents.resolved_at end,
					fp_detector  = case when incidents.status in ('resolved', 'closed') then null else incidents.fp_detector end,
					fp_cause     = case when incidents.status in ('resolved', 'closed') then null else incidents.fp_cause end,
					sla_due_at   = case when incidents.status in ('resolved', 'closed') then excluded.sla_due_at else incidents.sla_due_at end,
					escalated_at = case when incidents.status in ('resolved', 'closed') then null else incidents.escalated_at end,
					risk_threshold_breached_at = case when incidents.status in ('resolved', 'closed') then null else incidents.risk_threshold_breached_at end,
					secret_ticket_at = case when incidents.status in ('resolved', 'closed') then null else incidents.secret_ticket_at end,
					updated_at   = now()
				returning id, (xmax = 0) as created
			)
			select upserted.id, upserted.created, coalesce((select status in ('resolved', 'closed') from prior), false)
			  from upserted`,
			uuid.New(), tenantID, dedupe, severity, SIEMAlertChannel, a.DeviceID, a.UserRef,
			at, at.Add(hours.Duration(severity)),
		).Scan(&res.ID, &res.Created, &res.Reopened)
	})
	return res, err
}

// severityRank orders the severity vocabulary for "only rises".
func severityRank(col string) string {
	return "(case " + col + " when 'critical' then 4 when 'high' then 3 when 'medium' then 2 when 'low' then 1 else 0 end)"
}

// DeviceIDByHostname finds the workspace's live device with this hostname,
// the most recently seen when several share it. Case-insensitive, as SIEMs
// often upper- or lower-case host names.
func (db *DB) DeviceIDByHostname(ctx context.Context, tenantID uuid.UUID, hostname string) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id from devices
			 where lower(hostname) = lower($1) and retired_at is null
			 order by last_seen_at desc nulls last
			 limit 1`, strings.TrimSpace(hostname)).Scan(&id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrDeviceNotFound
	}
	return id, err
}

// IncidentIDByNumber resolves the number the console shows (INC-1043 is 1043).
func (db *DB) IncidentIDByNumber(ctx context.Context, tenantID uuid.UUID, number int64) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select id from incidents where number = $1`, number).Scan(&id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrIncidentNotFound
	}
	return id, err
}
