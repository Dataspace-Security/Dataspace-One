package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Data-subject access requests -- docs/features/09-compliance-governance.md's
// "Data-subject rights automation" gap. Phase one only: find and export what
// this tenant's database holds about one person, keyed on their email. The
// harder half, erasure, is deliberately not attempted here -- audit_log is
// append-only and hash-chained (0002_rls.sql revokes update/delete on it
// entirely), so redacting one person's rows would break chain verification
// for every row after theirs, and the free-text columns below (actor_user,
// user_ref, author_email) are denormalized copies that outlive the account
// they were copied from, unlike the FK columns retention already nulls out
// on delete. An honest erasure implementation needs its own design, not a
// same-day addition to an export feature.
//
// Scope, stated explicitly rather than left to be discovered: this finds
// data recorded ABOUT the person as a monitored user -- what they did, what
// happened to them -- not administrative actions they took on someone
// else's behalf (assigning or resolving another person's incident). It also
// cannot attribute at-rest files to an individual: discovery_findings is
// keyed on device_id, and no table links a device to a human owner, so a
// full-disk scan's findings are absent from every export this produces.
// SubjectCoverageNote states that limitation in the response itself, not
// only in documentation an operator might not have read.
const SubjectCoverageNote = "does not include discovery findings (files at rest): " +
	"devices are not currently linked to an individual owner, so at-rest data cannot be attributed to a person"

// subjectPageSize caps each category the same way every other list endpoint
// in this codebase caps itself (EventPageSize, AuditPageSize). A DSAR export
// is a rare, operator-initiated read, not a hot path an index would be
// justified for -- see ListAuditEntries' own comment on that -- but it still
// must not return an unbounded result for a subject with years of history.
const subjectPageSize = 500

// SubjectRecord is everything FindSubjectData could attribute to one person.
type SubjectRecord struct {
	Identifier  string    `json:"identifier"`
	GeneratedAt time.Time `json:"generated_at"`

	// Account is nil when the identifier does not match a console user in
	// this tenant -- the person may still appear in events (a monitored
	// employee with no console access of their own).
	Account *User `json:"account,omitempty"`

	Events           []Event           `json:"events"`
	Incidents        []Incident        `json:"incidents"`
	IncidentNotes    []IncidentNote    `json:"incident_notes"`
	ApprovalRequests []ApprovalRequest `json:"approval_requests"`
	AuditEntries     []AuditEntry      `json:"audit_entries"`

	// Truncated names every category that hit subjectPageSize, so a reader
	// knows this export may not be complete rather than assuming it is.
	Truncated []string `json:"truncated,omitempty"`

	CoverageNote string `json:"coverage_note"`
}

// FindSubjectData assembles the DSAR export for identifier (an email
// address) within tenantID. Every query is tenant-scoped through InTenant,
// so RLS -- not the WHERE clause -- is the actual isolation boundary, the
// same as everywhere else in this package.
func (db *DB) FindSubjectData(ctx context.Context, tenantID uuid.UUID, identifier string) (SubjectRecord, error) {
	rec := SubjectRecord{
		Identifier:   identifier,
		GeneratedAt:  time.Now().UTC(),
		CoverageNote: SubjectCoverageNote,
	}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var u User
		err := tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role,
			       may_view_evidence, disabled, is_service_account
			from users where email = $1`, identifier,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role,
			&u.MayViewEvidence, &u.Disabled, &u.IsServiceAccount)
		switch {
		case err == nil:
			rec.Account = &u
		case err == pgx.ErrNoRows:
			// No console account. Still worth searching everything else --
			// most monitored employees have never signed in.
		default:
			return fmt.Errorf("look up account: %w", err)
		}

		incidentRows, err := tx.Query(ctx, `
			select id, status, resolution, severity, risk_score, coalesce(channel, ''),
			       device_id, coalesce(user_ref, ''), policy_id, policy_version,
			       first_seen, last_seen, event_count, sla_due_at, escalated_at
			from incidents
			where user_ref = $1
			order by last_seen desc
			limit $2`, identifier, subjectPageSize)
		if err != nil {
			return fmt.Errorf("find incidents: %w", err)
		}
		defer incidentRows.Close()
		for incidentRows.Next() {
			var i Incident
			if err := incidentRows.Scan(&i.ID, &i.Status, &i.Resolution, &i.Severity, &i.RiskScore,
				&i.Channel, &i.DeviceID, &i.UserRef, &i.PolicyID, &i.PolicyVersion,
				&i.FirstSeen, &i.LastSeen, &i.EventCount, &i.SLADueAt, &i.EscalatedAt); err != nil {
				return fmt.Errorf("scan incident: %w", err)
			}
			rec.Incidents = append(rec.Incidents, i)
		}
		if err := incidentRows.Err(); err != nil {
			return err
		}
		if len(rec.Incidents) == subjectPageSize {
			rec.Truncated = append(rec.Truncated, "incidents")
		}

		noteRows, err := tx.Query(ctx, `
			select id, incident_id, author_id, author_email, body, created_at
			from incident_notes
			where author_email = $1
			order by created_at desc
			limit $2`, identifier, subjectPageSize)
		if err != nil {
			return fmt.Errorf("find incident notes: %w", err)
		}
		defer noteRows.Close()
		for noteRows.Next() {
			var n IncidentNote
			if err := noteRows.Scan(&n.ID, &n.IncidentID, &n.AuthorID, &n.AuthorEmail,
				&n.Body, &n.CreatedAt); err != nil {
				return fmt.Errorf("scan incident note: %w", err)
			}
			rec.IncidentNotes = append(rec.IncidentNotes, n)
		}
		if err := noteRows.Err(); err != nil {
			return err
		}
		if len(rec.IncidentNotes) == subjectPageSize {
			rec.Truncated = append(rec.Truncated, "incident_notes")
		}

		approvalRows, err := tx.Query(ctx, `
			select id, device_id, dedupe_key, channel, actor_user, message,
			       requested_at, status, decided_at, decided_by, coalesce(note, '')
			from approval_requests
			where actor_user = $1
			order by requested_at desc
			limit $2`, identifier, subjectPageSize)
		if err != nil {
			return fmt.Errorf("find approval requests: %w", err)
		}
		defer approvalRows.Close()
		for approvalRows.Next() {
			var a ApprovalRequest
			if err := approvalRows.Scan(&a.ID, &a.DeviceID, &a.DedupeKey, &a.Channel, &a.ActorUser,
				&a.Message, &a.RequestedAt, &a.Status, &a.DecidedAt, &a.DecidedBy, &a.Note); err != nil {
				return fmt.Errorf("scan approval request: %w", err)
			}
			rec.ApprovalRequests = append(rec.ApprovalRequests, a)
		}
		if err := approvalRows.Err(); err != nil {
			return err
		}
		if len(rec.ApprovalRequests) == subjectPageSize {
			rec.Truncated = append(rec.Truncated, "approval_requests")
		}

		return nil
	})
	if err != nil {
		return SubjectRecord{}, fmt.Errorf("store: find subject data: %w", err)
	}

	// Reuses the existing, already-tested list paths rather than
	// duplicating their SQL: ListEvents' Actor filter and
	// ListAuditEntries' ActorEmail filter already do exactly this
	// comparison. Neither selects the evidence column -- that stays behind
	// its own separately-audited grant (internal/server/api's evidence
	// endpoint), deliberately: the matched content in an employee's copy of
	// a customer file is personal data about the customer, not about the
	// employee, and does not belong in this export.
	events, err := db.ListEvents(ctx, tenantID, EventFilter{Actor: identifier, Limit: subjectPageSize})
	if err != nil {
		return SubjectRecord{}, fmt.Errorf("store: find subject data: find events: %w", err)
	}
	rec.Events = events
	if len(events) == subjectPageSize {
		rec.Truncated = append(rec.Truncated, "events")
	}

	auditEntries, err := db.ListAuditEntries(ctx, tenantID, AuditFilter{ActorEmail: identifier, Limit: subjectPageSize})
	if err != nil {
		return SubjectRecord{}, fmt.Errorf("store: find subject data: find audit entries: %w", err)
	}
	rec.AuditEntries = auditEntries
	if len(auditEntries) == subjectPageSize {
		rec.Truncated = append(rec.Truncated, "audit_entries")
	}

	return rec, nil
}
