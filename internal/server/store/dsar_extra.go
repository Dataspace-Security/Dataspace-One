package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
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
	// Withheld is what a legal hold kept from that erasure, if one was in
	// force.
	Withheld *ErasureWithheld `json:"withheld,omitempty"`
}

// SubjectCleanupTask is a data-at-rest clean-up task whose owner is the
// person being exported (0111): the file on their device, what they were
// asked to do with it, and the account it was matched to.
type SubjectCleanupTask struct {
	ID         uuid.UUID `json:"id"`
	Hostname   string    `json:"hostname"`
	Path       string    `json:"path"`
	Label      string    `json:"label"`
	Action     string    `json:"action"`
	Status     string    `json:"status"`
	OwnerRef   string    `json:"owner_ref,omitempty"`
	OwnerEmail string    `json:"owner_email,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// SubjectRemoteSession is a remote-connect session whose desktop account is
// the person being exported (0115): who viewed the screen, under what
// capability, and when. The grant token is never in the record.
type SubjectRemoteSession struct {
	ID              uuid.UUID  `json:"id"`
	Hostname        string     `json:"hostname"`
	TechnicianEmail string     `json:"technician_email"`
	State           string     `json:"state"`
	Consent         string     `json:"consent"`
	LocalUser       string     `json:"local_user"`
	RequestedAt     time.Time  `json:"requested_at"`
	EndedAt         *time.Time `json:"ended_at,omitempty"`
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

// refNamesTheSubject is the predicate, over a free-text user reference (a
// device owner, a desktop account), that the reference names the person being
// exported: the whole, domain-qualified reference equals the identifier,
// case-insensitively. An address matches only the same address, a DOMAIN\user
// logon name only the same DOMAIN\user. The identifier is bound as parameter
// idx.
//
// Never the local part alone. It used to be, and so a request for
// jdoe@acme.com also found and blanked jdoe@vendor.com and OTHER\jdoe --
// erasing other people. Nothing in the schema records that a logon name and
// an address are the same person, so no such alias is inferred here; a
// person known under both is erased by asking for each.
func refNamesTheSubject(col string, idx int) string {
	return fmt.Sprintf(`(lower(%[1]s) = lower($%[2]d))`, col, idx)
}

// subjectInTextPattern is a case-insensitive (~*) Postgres regular expression
// that finds identifier as a whole identity inside free text -- not as the
// tail of a longer address (xjdoe@acme.com), the head of a longer domain
// (jdoe@acme.com.evil), or the user part of another domain's logon name.
// A sentence-ending full stop after it still counts as a boundary.
func subjectInTextPattern(identifier string) string {
	return `(?<![[:alnum:]._%+\\-])` + regexp.QuoteMeta(identifier) + `(?![[:alnum:]_\\-]|\.[[:alnum:]])`
}

func findSubjectExtrasTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, identifier string, rec *SubjectRecord) error {
	capped := func(n int, category string) {
		if n == subjectPageSize {
			rec.Truncated = append(rec.Truncated, category)
		}
	}

	// Clean-up tasks (0111) whose owner is the person: the file on their
	// device and the account it was matched to. Matched by the owner's email
	// or the device-reported owner reference, the same ref shape subjectAccounts
	// resolves elsewhere.
	rows, err := tx.Query(ctx, `
		select t.id, coalesce(d.hostname, ''), t.path, t.label, t.action, t.status,
		       t.owner_ref, coalesce(t.owner_email, ''), t.created_at
		from cleanup_tasks t
		left join devices d on d.tenant_id = t.tenant_id and d.id = t.device_id
		where lower(t.owner_email) = lower($1) or `+refNamesTheSubject("t.owner_ref", 1)+`
		order by t.created_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find clean-up tasks: %w", err)
	}
	for rows.Next() {
		var c SubjectCleanupTask
		if err := rows.Scan(&c.ID, &c.Hostname, &c.Path, &c.Label, &c.Action,
			&c.Status, &c.OwnerRef, &c.OwnerEmail, &c.CreatedAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan clean-up task: %w", err)
		}
		rec.CleanupTasks = append(rec.CleanupTasks, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.CleanupTasks), "cleanup_tasks")

	// Remote sessions (0115) whose desktop account answered the consent:
	// local_user is the account the kernel named. Matched the way a user
	// reference is matched elsewhere in this export.
	rows, err = tx.Query(ctx, `
		select s.id, coalesce(d.hostname, ''), s.technician_email, s.state, s.consent,
		       s.local_user, s.requested_at, s.ended_at
		from remote_sessions s
		left join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
		where `+refNamesTheSubject("s.local_user", 1)+`
		order by s.requested_at desc
		limit $2`, identifier, subjectPageSize)
	if err != nil {
		return fmt.Errorf("find remote sessions: %w", err)
	}
	for rows.Next() {
		var s SubjectRemoteSession
		if err := rows.Scan(&s.ID, &s.Hostname, &s.TechnicianEmail, &s.State, &s.Consent,
			&s.LocalUser, &s.RequestedAt, &s.EndedAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan remote session: %w", err)
		}
		rec.RemoteSessions = append(rec.RemoteSessions, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	capped(len(rec.RemoteSessions), "remote_sessions")

	// False-positive reports: keyed by the event, not the person, so they
	// are attributed through the event that names them.
	rows, err = tx.Query(ctx, `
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

	// Both kinds of reveal: one analyst opening a case (0104), and a
	// four-eyes reveal approved by a second person (0441), dated when it
	// was approved and attributed to the approver.
	rows, err = tx.Query(ctx, `
		select id, revealed_at, email from (
			select i.id, i.identity_revealed_at as revealed_at, coalesce(u.email, '') as email
			from incidents i
			left join users u on u.id = i.identity_revealed_by
			where i.user_ref = $1 and i.identity_revealed_at is not null
			union all
			select i.id, r.decided_at, coalesce(u.email, '')
			from identity_reveal_requests r
			join incidents i on i.tenant_id = r.tenant_id and i.id = r.incident_id
			left join users u on u.id = r.decided_by
			where i.user_ref = $1 and r.status = 'approved'
		) reveals
		order by revealed_at desc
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
		   or r.detail ~* $3
		order by r.received_at desc
		limit $2`, identifier, subjectPageSize, subjectInTextPattern(identifier))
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
		select erased_at, counts, withheld from dsar_erasures
		where subject_hash = $1
		order by erased_at desc
		limit $2`, SubjectHash(tenantID, identifier), subjectPageSize)
	if err != nil {
		return fmt.Errorf("find erasures: %w", err)
	}
	for rows.Next() {
		var e SubjectErasure
		var raw, withheld []byte
		if err := rows.Scan(&e.ErasedAt, &raw, &withheld); err != nil {
			rows.Close()
			return fmt.Errorf("scan erasure: %w", err)
		}
		e.Counts = map[string]int{}
		_ = json.Unmarshal(raw, &e.Counts)
		if withheld != nil {
			var w ErasureWithheld
			if json.Unmarshal(withheld, &w) == nil {
				e.Withheld = &w
			}
		}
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
	// Older events name the mailbox as their user; newer ones carry it as an
	// unverified mailbox and no user (0129). Both are the person's address,
	// so both are in the export.
	for _, d := range devices {
		device := d
		for _, f := range []EventFilter{
			{Actor: identifier, DeviceID: &device, Limit: subjectPageSize},
			{UnverifiedMailbox: identifier, DeviceID: &device, Limit: subjectPageSize},
		} {
			events, err := db.ListEvents(ctx, tenantID, f)
			if err != nil {
				return fmt.Errorf("find mail check events: %w", err)
			}
			rec.MailCheckEvents = append(rec.MailCheckEvents, events...)
			if len(events) == subjectPageSize && !slices.Contains(rec.Truncated, "mail_check_events") {
				rec.Truncated = append(rec.Truncated, "mail_check_events")
			}
		}
	}
	return nil
}

// subjectExtraErasureSteps is the erasure of the Phase 2-5 tables, as steps
// EraseSubjectDataBy runs (or, under a legal hold, only counts).
func subjectExtraErasureSteps(identifier string, erased *ErasedCounts, withheld *ErasureWithheld) []subjectErasureStep {
	return []subjectErasureStep{
		// Kept AI prompt/response bodies on this person's events (N1).
		// Deleted, not blanked: the body is the sensitive content. Join while
		// events still name them; runs before the events blanking steps.
		// Archived events count too: retention moves events to the archive
		// but leaves their transcripts in place.
		{
			table: "ai_transcripts t",
			where: `exists (
				select 1 from events e
				where e.tenant_id = t.tenant_id and e.id = t.event_id
				  and (e.actor_user = $1 or e.unverified_mailbox = $1))
			  or exists (
				select 1 from events_archive e
				where e.tenant_id = t.tenant_id and e.id = t.event_id
				  and (e.actor_user = $1 or e.unverified_mailbox = $1))`,
			args:   []any{identifier},
			erased: &erased.AITranscripts, withheld: &withheld.AITranscripts,
			reach: `exists (
				select 1 from events e
				where e.tenant_id = t.tenant_id and e.id = t.event_id
				  and e.device_id = any(%[1]s))
			  or exists (
				select 1 from events_archive e
				where e.tenant_id = t.tenant_id and e.id = t.event_id
				  and e.device_id = any(%[1]s))`,
		},
		// First sight of the person on a channel or at a destination (0398).
		// Deleted: the row is the person's name and where they sent data.
		{
			table: "risk_first_seen f", where: `f.actor_user = $1`, args: []any{identifier},
			erased: &erased.RiskFirstSeen, withheld: &withheld.RiskFirstSeen,
			// Per person, no device of its own: reached when the hold names them.
			reach: `false`,
		},
		// The comment on each of the person's own reports, found through
		// their events: the join is how a report is attributed at all.
		{
			table: "false_positive_reports f",
			where: `f.comment is not null and f.comment <> $2
			  and exists (
				select 1 from events e
				where e.device_id = f.device_id and e.event_id = f.event_id and e.actor_user = $1)`,
			args:   []any{identifier, erasedPlaceholder},
			set:    `comment = $2`,
			erased: &erased.FalsePositiveReports, withheld: &withheld.FalsePositiveReports,
			reach: `f.device_id = any(%[1]s)`,
		},
		// Deleted, which lifts any block still in force.
		{
			table: "adaptive_escalations a", where: `a.actor_user = $1`, args: []any{identifier},
			erased: &erased.AdaptiveEscalations, withheld: &withheld.AdaptiveEscalations,
			// A block is per person and policy: no device of its own and no
			// other person. It is reached when the hold names the person, or
			// through the events that opened it (the events steps).
			reach: `false`,
		},
		{
			table: "device_tamper_reports r", where: `r.detail ~* $1`,
			args: []any{subjectInTextPattern(identifier)},
			set:  `detail = regexp_replace(detail, $1, $2, 'gi')`, setArgs: []any{erasedPlaceholder},
			erased: &erased.TamperReports, withheld: &withheld.TamperReports,
			reach: `r.device_id = any(%[1]s)`,
		},
		// Clean-up tasks about the person's files: blank the identifying owner
		// columns to the erasure placeholder (the task's file and the action
		// asked of it stay: they are about the file, not the person). The same
		// ref predicate the export used, so erasure reaches exactly the rows an
		// export would have found.
		{
			table: "cleanup_tasks t",
			where: `(lower(t.owner_email) = lower($1) or ` + refNamesTheSubject("t.owner_ref", 1) + `)
			  and t.owner_ref <> $2`,
			args:   []any{identifier, erasedPlaceholder},
			set:    `owner_ref = $2, owner_email = $2`,
			erased: &erased.CleanupTasks, withheld: &withheld.CleanupTasks,
			reach: `t.device_id = any(%[1]s)
				or exists (select 1 from users u where u.id in (t.created_by, t.resolved_by) and lower(u.email) = any(%[2]s))`,
		},
		// Remote sessions the person's desktop account answered: blank
		// local_user to the placeholder, keep the session (the technician's
		// visit, not the person's).
		{
			table:  "remote_sessions s",
			where:  refNamesTheSubject("s.local_user", 1) + ` and s.local_user <> $2`,
			args:   []any{identifier, erasedPlaceholder},
			set:    `local_user = $2`,
			erased: &erased.RemoteSessions, withheld: &withheld.RemoteSessions,
			reach: `s.device_id = any(%[1]s) or lower(s.technician_email) = any(%[2]s)`,
		},
	}
}

func recordErasureTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, identifier string, by *uuid.UUID, counts ErasedCounts) error {
	// counts stays a flat name -> number object (SubjectErasure.Counts reads
	// it back as one); what a hold withheld goes in its own column.
	withheld := counts.Withheld
	counts.Withheld = nil
	raw, err := json.Marshal(counts)
	if err != nil {
		return err
	}
	var withheldRaw []byte
	if withheld != nil {
		if withheldRaw, err = json.Marshal(withheld); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `
		insert into dsar_erasures (id, tenant_id, subject_hash, erased_by, counts, withheld)
		values ($1, $2, $3, $4, $5, $6)`,
		NewID(), tenantID, SubjectHash(tenantID, identifier), by, raw, withheldRaw); err != nil {
		return fmt.Errorf("record erasure: %w", err)
	}
	return nil
}
