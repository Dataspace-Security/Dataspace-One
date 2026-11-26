package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Data-subject access requests -- docs/features/09-compliance-governance.md's
// "Data-subject rights automation" gap. Find and export what this tenant's
// database holds about one person, keyed on their email (phase one), and
// erase the free-text columns that identify them by it (phase two, below).
//
// audit_log stays permanently out of scope for erasure, in both phases:
// it is append-only and hash-chained (0002_rls.sql revokes update/delete on
// it entirely), so redacting one person's rows there would break chain
// verification for every row after theirs -- the explicit, documented
// exception DPDP and GDPR both allow erasure to carve out for records a
// controller is separately obligated to keep.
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
	// ExceptionGrants are the exceptions granted to this person (0102).
	ExceptionGrants []ExceptionGrant `json:"exception_grants"`
	AuditEntries    []AuditEntry     `json:"audit_entries"`

	// The Phase 2-5 tables that hold something about the person (0100-0107).

	// FalsePositiveReports are the person's own "this was wrong" reports on
	// their events, comment included: their words about their work.
	FalsePositiveReports []SubjectFalsePositiveReport `json:"false_positive_reports"`
	// AdaptiveEscalations are stricter-on-repeat blocks opened on them.
	AdaptiveEscalations []SubjectEscalation `json:"adaptive_escalations"`
	// IncidentTags are the tags analysts put on their incidents.
	IncidentTags []SubjectIncidentTag `json:"incident_tags"`
	// PseudonymReveals are the moments an analyst saw their real name on a
	// case while pseudonyms were on.
	PseudonymReveals []SubjectReveal `json:"pseudonym_reveals"`
	// TamperReports are tamper-protection reports from the devices their
	// events came from. Attributed by device: no table links a device to a
	// person, so these are the reports from machines the person used, not
	// reports that name them.
	TamperReports []TamperReport `json:"tamper_reports"`
	// MailCheckEvents are the events the Outlook add-in's mail check
	// recorded for their mailbox, listed apart because they come from a
	// different channel than the endpoint agent. Those recorded before 0125
	// name the mailbox as their user and are in Events too; later ones carry
	// it only as an unverified mailbox and are listed here alone.
	MailCheckEvents []Event `json:"mail_check_events"`
	// CleanupTasks are the data-at-rest clean-up tasks (0111) whose owner is
	// the person: owner_email is the matched account, owner_ref the device's
	// reported owner. Both name them, so both are in the export.
	CleanupTasks []SubjectCleanupTask `json:"cleanup_tasks"`
	// RemoteSessions are the remote-connect sessions (0115) whose desktop
	// account is the person's: local_user is the account whose helper
	// answered the consent, as the kernel named it.
	RemoteSessions []SubjectRemoteSession `json:"remote_sessions"`
	// Erasures are earlier erasures of this identifier, found by its hash.
	Erasures []SubjectErasure `json:"erasures"`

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
		// Non-nil from the start, not just "happens to be non-nil once
		// something is appended": an identifier nothing matches -- the
		// common case right after EraseSubjectData runs -- must still come
		// back as an empty JSON array, not `null`. A client typed for
		// `Foo[]` that calls .length on what the wire actually sent for
		// "nothing found" gets exactly the crash this comment is here to
		// prevent; caught by driving the console's own erase-then-search
		// round trip against a live server, not by a unit test asserting
		// len() == 0, which cannot tell nil and empty apart.
		Events:           []Event{},
		Incidents:        []Incident{},
		IncidentNotes:    []IncidentNote{},
		ApprovalRequests: []ApprovalRequest{},
		AuditEntries:     []AuditEntry{},

		ExceptionGrants:      []ExceptionGrant{},
		FalsePositiveReports: []SubjectFalsePositiveReport{},
		AdaptiveEscalations:  []SubjectEscalation{},
		IncidentTags:         []SubjectIncidentTag{},
		PseudonymReveals:     []SubjectReveal{},
		TamperReports:        []TamperReport{},
		MailCheckEvents:      []Event{},
		Erasures:             []SubjectErasure{},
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
			       requested_at, status, decided_at, decided_by, coalesce(note, ''),
			       kind, coalesce(reason, ''), coalesce(duration, ''), policy_id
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
				&a.Message, &a.RequestedAt, &a.Status, &a.DecidedAt, &a.DecidedBy, &a.Note,
				&a.Kind, &a.Reason, &a.Duration, &a.PolicyID); err != nil {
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

		grantRows, err := tx.Query(ctx, `select `+grantColumns+` `+grantFrom+`
			where g.actor_user = $1
			order by g.created_at desc
			limit $2`, identifier, subjectPageSize)
		if err != nil {
			return fmt.Errorf("find exception grants: %w", err)
		}
		defer grantRows.Close()
		for grantRows.Next() {
			g, err := scanGrant(grantRows)
			if err != nil {
				return fmt.Errorf("scan exception grant: %w", err)
			}
			rec.ExceptionGrants = append(rec.ExceptionGrants, g)
		}
		if err := grantRows.Err(); err != nil {
			return err
		}
		if len(rec.ExceptionGrants) == subjectPageSize {
			rec.Truncated = append(rec.Truncated, "exception_grants")
		}

		return findSubjectExtrasTx(ctx, tx, tenantID, identifier, &rec)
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
	if events != nil {
		rec.Events = events
	}
	if len(events) == subjectPageSize {
		rec.Truncated = append(rec.Truncated, "events")
	}

	auditEntries, err := db.ListAuditEntries(ctx, tenantID, AuditFilter{ActorEmail: identifier, Limit: subjectPageSize})
	if err != nil {
		return SubjectRecord{}, fmt.Errorf("store: find subject data: find audit entries: %w", err)
	}
	if auditEntries != nil {
		rec.AuditEntries = auditEntries
	}
	if len(auditEntries) == subjectPageSize {
		rec.Truncated = append(rec.Truncated, "audit_entries")
	}

	if err := db.findMailCheckEvents(ctx, tenantID, identifier, &rec); err != nil {
		return SubjectRecord{}, fmt.Errorf("store: find subject data: %w", err)
	}

	return rec, nil
}

// erasedPlaceholder replaces an identifying free-text value on erasure. Same
// bracket-lowercase convention internal/agent/decision.redactPlaceholder
// already uses for a matched span, a different word because this is a
// different act -- redaction masks content a policy caught; this removes
// the link between a row and the person retention rules do not otherwise
// reach.
const erasedPlaceholder = "[erased]"

// ErasedPlaceholder is the value EraseSubjectData writes into an identifying
// free-text column. Exported so tests of the code that keys off that value
// (e.g. the stricter-on-repeat count, which must not count it as a person)
// can name it rather than copy the string.
const ErasedPlaceholder = erasedPlaceholder

// ErasedCounts is how many rows in each free-text column EraseSubjectData
// touched -- returned to the caller so an admin sees exactly what erasure
// did, not just that it ran.
type ErasedCounts struct {
	Events           int `json:"events"`
	Incidents        int `json:"incidents"`
	IncidentNotes    int `json:"incident_notes"`
	ApprovalRequests int `json:"approval_requests"`
	// ExceptionGrants: an erased person's grants stop matching anyone, which
	// ends any still in force for them -- erasure never widens one.
	ExceptionGrants int `json:"exception_grants"`
	// FalsePositiveReports: the comment on each report about one of their
	// events is replaced; the report itself (that the policy misfired)
	// stays, because it is about the policy.
	FalsePositiveReports int `json:"false_positive_reports"`
	// AdaptiveEscalations are deleted, which lifts any block still in force:
	// they are short-lived state keyed on the person, and two people's rows
	// for one policy cannot both become "[erased]" under its unique key.
	AdaptiveEscalations int `json:"adaptive_escalations"`
	// TamperReports: any report whose text names the person has the name
	// replaced. Rare -- the agent writes these -- but not impossible.
	TamperReports int `json:"tamper_reports"`
	// CleanupTasks: a task whose owner is the person has its owner reference
	// and matched email blanked, so the task stops naming them. The task
	// itself (that a file exists and an action was asked) stays: it is about
	// the file, not the person.
	CleanupTasks int `json:"cleanup_tasks"`
	// RemoteSessions: a session the person's desktop account answered has its
	// local_user blanked. The rest of the session (who sent it, what was
	// granted, when it ran) is the record of the technician's visit, not of
	// the person at the screen, and stays.
	RemoteSessions int `json:"remote_sessions"`

	// Withheld is set when a legal hold was in force: what erasure left
	// naming the person because the hold exempts it, and why. Nil when no
	// hold applied. Stored apart from the counts (dsar_erasures.withheld).
	Withheld *ErasureWithheld `json:"withheld,omitempty"`
}

// ErasureWithheldLegalHold is ErasureWithheld.Reason when a legal hold kept
// the rows.
const ErasureWithheldLegalHold = "legal_hold"

// erasureWithheldNote is the sentence stored with a withheld erasure, so the
// record explains itself to whoever reads it later without this source.
const erasureWithheldNote = "a legal hold was in force for this workspace: incidents, incident notes, " +
	"the events behind incidents and the employee reports on those events were kept as they are. " +
	"Erase the identifier again once the hold is released to finish."

// ErasureWithheld is what a DSAR erasure did not touch because a legal hold
// exempts it, and why. Held data is exempt from erasure: a regulator or a
// court asked for the record to stay as it is, and rewriting the name on an
// incident under hold is altering held evidence. The rest of the erasure
// still runs; the request does not fail.
//
// The hold's own reason text is deliberately not copied here: this record
// is read back into the person's own DSAR export, and the reason for a hold
// (often an investigation of them) is not theirs to read from it.
type ErasureWithheld struct {
	Reason string `json:"reason"`
	// HoldSince is when the hold in force at erasure was set.
	HoldSince time.Time `json:"hold_since"`

	Incidents            int `json:"incidents"`
	IncidentNotes        int `json:"incident_notes"`
	Events               int `json:"events"`
	FalsePositiveReports int `json:"false_positive_reports"`

	Note string `json:"note"`
}

// EraseSubjectData redacts identifier out of every free-text column
// FindSubjectData reads it back from, within tenantID. It is the harder
// half of DSAR this package's own header used to defer -- see that comment
// for what stays permanently out of scope (audit_log) and why.
//
// Four columns, not the three docs/features/09-compliance-governance.md
// originally named (events.actor_user, incidents.user_ref,
// incident_notes.author_email): FindSubjectData's own query already reads a
// fourth, approval_requests.actor_user, the identical free-text-copy shape
// as the other three, and leaving it out would erase a person from three of
// the four categories the export itself surfaces them in.
//
// Deliberately not attempted here: incident_notes.body, an analyst's own
// investigation text that happens to have been authored by the person being
// erased -- removing it deletes investigation history, a call this function
// does not make unilaterally. It is not one of the identifying columns; it
// is the record's substance, the same distinction that keeps this function
// away from events.object_path or incidents.channel.
//
// # Legal holds
//
// While the tenant has a legal hold in force (0120), erasure leaves held data
// alone: incidents.user_ref, incident_notes.author_email, events.actor_user
// on any event behind an incident, and the comment on an employee report
// about such an event. The guard is in each UPDATE's SQL, not a branch around
// it. What was left, and why, is returned in ErasedCounts.Withheld and stored
// with the erasure record; everything else is erased as usual.
//
// All four UPDATEs run inside the one db.InTenant transaction, so a caller
// never observes a partial erasure -- three columns cleared and a fourth
// still naming the person because of a mid-request failure. Idempotent: a
// second call against the same identifier finds nothing left to match and
// returns zero counts, rather than erroring.
func (db *DB) EraseSubjectData(ctx context.Context, tenantID uuid.UUID, identifier string) (ErasedCounts, error) {
	return db.EraseSubjectDataBy(ctx, tenantID, identifier, nil)
}

// EraseSubjectDataBy is EraseSubjectData recording who asked. Besides the
// identifying columns, it reaches the Phase 2-5 tables (see ErasedCounts)
// and records the erasure in dsar_erasures under the identifier's hash,
// in the same transaction. The audit log is not touched: its rows are
// hash-chained and append-only, so the erasure is recorded beside it
// rather than by rewriting it, and the chain still verifies.
func (db *DB) EraseSubjectDataBy(ctx context.Context, tenantID uuid.UUID, identifier string, by *uuid.UUID) (ErasedCounts, error) {
	var counts ErasedCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// What a hold keeps, counted before anything changes so the record
		// can say exactly what was left and why.
		withheld, err := erasureWithheldTx(ctx, tx, tenantID, identifier)
		if err != nil {
			return err
		}
		counts.Withheld = withheld

		// The person's own reports first, while their events still name
		// them: the join is how a report is attributed at all.
		if err := eraseSubjectExtrasTx(ctx, tx, tenantID, identifier, &counts); err != nil {
			return err
		}
		for _, erase := range []struct {
			sql string
			n   *int
		}{
			{`update events e set actor_user = $1 where e.actor_user = $2
				and (e.incident_id is null or not ` + tenantHeld("e") + `)`, &counts.Events},
			{`update events e set unverified_mailbox = $1 where e.unverified_mailbox = $2
				and (e.incident_id is null or not ` + tenantHeld("e") + `)`, &counts.Events},
			{`update incidents i set user_ref = $1 where i.user_ref = $2
				and not ` + tenantHeld("i"), &counts.Incidents},
			{`update incident_notes n set author_email = $1 where n.author_email = $2
				and not ` + tenantHeld("n"), &counts.IncidentNotes},
			{`update approval_requests set actor_user = $1 where actor_user = $2`, &counts.ApprovalRequests},
			{`update exception_grants set actor_user = $1 where actor_user = $2`, &counts.ExceptionGrants},
		} {
			tag, err := tx.Exec(ctx, erase.sql, erasedPlaceholder, identifier)
			if err != nil {
				return err
			}
			*erase.n += int(tag.RowsAffected())
		}
		return recordErasureTx(ctx, tx, tenantID, identifier, by, counts)
	})
	if err != nil {
		return ErasedCounts{}, fmt.Errorf("store: erase subject data: %w", err)
	}
	return counts, nil
}

// tenantHeld is the SQL predicate that the row aliased alias belongs to a
// tenant with a legal hold in force.
func tenantHeld(alias string) string {
	return `exists (select 1 from legal_holds lh where lh.tenant_id = ` + alias + `.tenant_id)`
}

// erasureWithheldTx reports what a legal hold keeps from erasing identifier,
// or nil when no hold is in force. The counts are the rows the guarded
// UPDATEs in EraseSubjectDataBy and eraseSubjectExtrasTx will skip.
func erasureWithheldTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, identifier string) (*ErasureWithheld, error) {
	var since time.Time
	err := tx.QueryRow(ctx, `select held_at from legal_holds where tenant_id = $1`, tenantID).Scan(&since)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read legal hold: %w", err)
	}
	w := &ErasureWithheld{Reason: ErasureWithheldLegalHold, HoldSince: since, Note: erasureWithheldNote}
	if err := tx.QueryRow(ctx, `
		select (select count(*) from incidents where user_ref = $1),
		       (select count(*) from incident_notes where author_email = $1),
		       (select count(*) from events where (actor_user = $1 or unverified_mailbox = $1)
		                and incident_id is not null),
		       (select count(*) from false_positive_reports f
		        where f.comment is not null and f.comment <> $2
		          and exists (select 1 from events e
		                      where e.device_id = f.device_id and e.event_id = f.event_id
		                        and e.actor_user = $1 and e.incident_id is not null))`,
		identifier, erasedPlaceholder,
	).Scan(&w.Incidents, &w.IncidentNotes, &w.Events, &w.FalsePositiveReports); err != nil {
		return nil, fmt.Errorf("count held rows: %w", err)
	}
	return w, nil
}
