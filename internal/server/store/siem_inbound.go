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

// UpsertSIEMAlertIncident opens, or counts again, the incident for one SIEM
// alert. A resolved incident the same alert arrives on again is reopened, as an
// event would reopen it. created is true when the row is new.
func (db *DB) UpsertSIEMAlertIncident(ctx context.Context, tenantID uuid.UUID, a SIEMAlert) (id uuid.UUID, created bool, err error) {
	severity := a.Severity
	if severity == "" {
		severity = "medium"
	}
	at := a.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	dedupe := "siem:" + a.Destination + ":" + a.ExternalID
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		hours, err := slaHoursIn(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			insert into incidents (id, tenant_id, dedupe_key, severity, channel, device_id, user_ref,
			                       first_seen, last_seen, event_count, sla_due_at)
			values ($1, $2, $3, $4, $5, $6, nullif($7, ''), $8, $8, 1, $9)
			on conflict (tenant_id, dedupe_key) do update set
				last_seen   = greatest(incidents.last_seen, excluded.last_seen),
				event_count = incidents.event_count + 1,
				severity    = excluded.severity,
				status      = case when incidents.status = 'resolved' then 'new' else incidents.status end,
				resolution  = case when incidents.status = 'resolved' then null else incidents.resolution end,
				resolved_by = case when incidents.status = 'resolved' then null else incidents.resolved_by end,
				resolved_at = case when incidents.status = 'resolved' then null else incidents.resolved_at end,
				updated_at  = now()
			returning id, (xmax = 0)`,
			uuid.New(), tenantID, dedupe, severity, SIEMAlertChannel, a.DeviceID, a.UserRef,
			at, at.Add(hours.Duration(severity)),
		).Scan(&id, &created)
	})
	return id, created, err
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
