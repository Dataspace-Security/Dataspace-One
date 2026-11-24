package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The DSAR categories added after Phases 2-5, each a table that came to hold
// something about a person: their false-positive reports (0104), the
// stricter-on-repeat blocks opened on them (0100), the tags on their
// incidents (0103), pseudonym reveals (0104), tamper reports from the
// devices they used (0097) and the Outlook add-in's mail checks (0107).
// Kept apart from dsar.go so that file still reads as the original two
// phases.

// SubjectFalsePositiveReport is one of the person's own reports.
type SubjectFalsePositiveReport struct {
	DeviceID   uuid.UUID  `json:"device_id"`
	EventID    string     `json:"event_id"`
	PolicyID   *uuid.UUID `json:"policy_id,omitempty"`
	Comment    string     `json:"comment,omitempty"`
	ReportedAt time.Time  `json:"reported_at"`
}

// SubjectEscalation is a stricter-on-repeat block on the person.
type SubjectEscalation struct {
	ID           uuid.UUID  `json:"id"`
	PolicyID     uuid.UUID  `json:"policy_id"`
	TriggerCount int        `json:"trigger_count"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LiftedAt     *time.Time `json:"lifted_at,omitempty"`
}

// SubjectIncidentTag is one tag on one of the person's incidents.
type SubjectIncidentTag struct {
	IncidentID uuid.UUID `json:"incident_id"`
	Tag        string    `json:"tag"`
	CreatedAt  time.Time `json:"created_at"`
}

// SubjectReveal is the moment the person's name was shown on a case while
// pseudonyms were on.
type SubjectReveal struct {
	IncidentID      uuid.UUID `json:"incident_id"`
	RevealedAt      time.Time `json:"revealed_at"`
	RevealedByEmail string    `json:"revealed_by_email,omitempty"`
}

// SubjectErasure is an earlier erasure of the same identifier.
type SubjectErasure struct {
	ErasedAt time.Time      `json:"erased_at"`
	Counts   map[string]int `json:"counts"`
}

// SubjectHash is how an erased identifier is referred to afterwards: the
// sha256 of the tenant id and the lower-cased identifier. Salted with the
// tenant so the same person erased in two workspaces does not share a
// value. Not a secrecy measure -- an address is guessable -- but it keeps
// the erased address itself out of every record written after erasure.
func SubjectHash(tenantID uuid.UUID, identifier string) []byte {
	h := sha256.New()
	h.Write(tenantID[:])
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(identifier))))
	return h.Sum(nil)
}

func findSubjectExtrasTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, identifier string, rec *SubjectRecord) error {
	capped := func(n int, category string) {
		if n == subjectPageSize {
			rec.Truncated = append(rec.Truncated, category)
		}
	}

	// False-positive reports: keyed by the event, not the person, so they
	// are attributed through the event that names them.
	rows, err := tx.Query(ctx, `
		select f.device_id, f.event_id, f.policy_id, coalesce(f.comment, ''), f.reported_at
		from false_positive_reports f
		where exists (
			select 1 from events e
			where e.device_id = f.device_id and e.event_id = f.event_id and e.actor_user = $1)
		order by f.reported_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find false positive reports: %w", err)
	}
	for rows.Next() {
		var r SubjectFalsePositiveReport
		if err := rows.Scan(&r.DeviceID, &r.EventID, &r.PolicyID, &r.Comment, &r.ReportedAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan false positive report: %w", err)
		}
		rec.FalsePositiveReports = append(rec.FalsePositiveReports, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.FalsePositiveReports), "false_positive_reports")

	rows, err = tx.Query(ctx, `
		select id, policy_id, trigger_count, created_at, expires_at, lifted_at
		from adaptive_escalations
		where actor_user = $1
		order by created_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find adaptive escalations: %w", err)
	}
	for rows.Next() {
		var e SubjectEscalation
		if err := rows.Scan(&e.ID, &e.PolicyID, &e.TriggerCount, &e.CreatedAt, &e.ExpiresAt, &e.LiftedAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan adaptive escalation: %w", err)
		}
		rec.AdaptiveEscalations = append(rec.AdaptiveEscalations, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.AdaptiveEscalations), "adaptive_escalations")

	rows, err = tx.Query(ctx, `
		select t.incident_id, t.tag, t.created_at
		from incident_tags t
		join incidents i on i.tenant_id = t.tenant_id and i.id = t.incident_id
		where i.user_ref = $1
		order by t.created_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find incident tags: %w", err)
	}
	for rows.Next() {
		var tag SubjectIncidentTag
		if err := rows.Scan(&tag.IncidentID, &tag.Tag, &tag.CreatedAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan incident tag: %w", err)
		}
		rec.IncidentTags = append(rec.IncidentTags, tag)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.IncidentTags), "incident_tags")

	rows, err = tx.Query(ctx, `
		select i.id, i.identity_revealed_at, coalesce(u.email, '')
		from incidents i
		left join users u on u.id = i.identity_revealed_by
		where i.user_ref = $1 and i.identity_revealed_at is not null
		order by i.identity_revealed_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find pseudonym reveals: %w", err)
	}
	for rows.Next() {
		var r SubjectReveal
		if err := rows.Scan(&r.IncidentID, &r.RevealedAt, &r.RevealedByEmail); err != nil {
			rows.Close()
			return fmt.Errorf("scan pseudonym reveal: %w", err)
		}
		rec.PseudonymReveals = append(rec.PseudonymReveals, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.PseudonymReveals), "pseudonym_reveals")

	// Tamper reports from the devices the person's events came from, and any
	// whose text names them.
	rows, err = tx.Query(ctx, `
		select r.id, r.device_id, coalesce(d.hostname, ''), r.kind, r.detail, r.generation,
		       r.occurred_at, r.received_at, r.acknowledged_at
		from device_tamper_reports r
		left join devices d on d.tenant_id = r.tenant_id and d.id = r.device_id
		where r.device_id in (select distinct e.device_id from events e where e.actor_user = $1)
		   or strpos(lower(r.detail), $1) > 0
		order by r.received_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find tamper reports: %w", err)
	}
	for rows.Next() {
		var r TamperReport
		if err := rows.Scan(&r.ID, &r.DeviceID, &r.Hostname, &r.Kind, &r.Detail, &r.Generation,
			&r.OccurredAt, &r.ReceivedAt, &r.AcknowledgedAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan tamper report: %w", err)
		}
		rec.TamperReports = append(rec.TamperReports, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.TamperReports), "tamper_reports")

	rows, err = tx.Query(ctx, `
		select erased_at, counts from dsar_erasures
		where subject_hash = $1
		order by erased_at desc
		limit $2`, SubjectHash(tenantID, identifier), subjectPageSize)
	if err != nil {
		return fmt.Errorf("find erasures: %w", err)
	}
	for rows.Next() {
		var e SubjectErasure
		var raw []byte
		if err := rows.Scan(&e.ErasedAt, &raw); err != nil {
			rows.Close()
			return fmt.Errorf("scan erasure: %w", err)
		}
		e.Counts = map[string]int{}
		_ = json.Unmarshal(raw, &e.Counts)
		rec.Erasures = append(rec.Erasures, e)
	}
	rows.Close()
	return rows.Err()
}

// findMailCheckEvents lists the person's events recorded by the Outlook
// add-in's stand-in device(s).
func (db *DB) findMailCheckEvents(ctx context.Context, tenantID uuid.UUID, identifier string, rec *SubjectRecord) error {
	var devices []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id from devices where machine_id = $1`, MailAddinMachineID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			devices = append(devices, id)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("find mail check device: %w", err)
	}
	for _, d := range devices {
		device := d
		events, err := db.ListEvents(ctx, tenantID, EventFilter{Actor: identifier, DeviceID: &device, Limit: subjectPageSize})
		if err != nil {
			return fmt.Errorf("find mail check events: %w", err)
		}
		rec.MailCheckEvents = append(rec.MailCheckEvents, events...)
		if len(events) == subjectPageSize {
			rec.Truncated = append(rec.Truncated, "mail_check_events")
		}
	}
	return nil
}

func eraseSubjectExtrasTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, identifier string, counts *ErasedCounts) error {
	tag, err := tx.Exec(ctx, `
		update false_positive_reports f set comment = $1
		where f.comment is not null and f.comment <> $1
		  and exists (
			select 1 from events e
			where e.device_id = f.device_id and e.event_id = f.event_id and e.actor_user = $2)`,
		erasedPlaceholder, identifier)
	if err != nil {
		return fmt.Errorf("erase false positive report comments: %w", err)
	}
	counts.FalsePositiveReports = int(tag.RowsAffected())

	tag, err = tx.Exec(ctx, `delete from adaptive_escalations where actor_user = $1`, identifier)
	if err != nil {
		return fmt.Errorf("erase adaptive escalations: %w", err)
	}
	counts.AdaptiveEscalations = int(tag.RowsAffected())

	tag, err = tx.Exec(ctx, `
		update device_tamper_reports
		set detail = regexp_replace(detail, $2, $1, 'gi')
		where strpos(lower(detail), $3) > 0`,
		erasedPlaceholder, regexp.QuoteMeta(identifier), identifier)
	if err != nil {
		return fmt.Errorf("erase tamper report detail: %w", err)
	}
	counts.TamperReports = int(tag.RowsAffected())
	return nil
}

func recordErasureTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, identifier string, by *uuid.UUID, counts ErasedCounts) error {
	raw, err := json.Marshal(counts)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		insert into dsar_erasures (id, tenant_id, subject_hash, erased_by, counts)
		values ($1, $2, $3, $4, $5)`,
		NewID(), tenantID, SubjectHash(tenantID, identifier), by, raw); err != nil {
		return fmt.Errorf("record erasure: %w", err)
	}
	return nil
}
