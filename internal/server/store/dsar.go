package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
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
	// different channel than the endpoint agent. Those recorded before 0129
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
	// AITranscripts: kept AI prompt/response bodies on this person's events
	// are deleted. The event rows themselves are blanked by the events steps.
	AITranscripts int `json:"ai_transcripts"`
	// RiskFirstSeen: the first-use rows naming the person are deleted.
	RiskFirstSeen int `json:"risk_first_seen"`

	// Withheld is set when a legal hold was in force: everything erasure
	// left naming the person, per category, and why. Every count above is
	// then zero. Nil when no hold applied. Stored apart from the counts
	// (dsar_erasures.withheld).
	Withheld *ErasureWithheld `json:"withheld,omitempty"`
}

// ErasureWithheldLegalHold is ErasureWithheld.Reason when a legal hold kept
// the rows.
const ErasureWithheldLegalHold = "legal_hold"

// erasureWithheldNote is the sentence stored with a withheld erasure, so the
// record explains itself to whoever reads it later without this source.
const erasureWithheldNote = "A legal hold was in force for this workspace, so nothing was erased. " +
	"Every row this request would have erased or blanked was kept as it is, and is counted here. " +
	"Request erasure again once the hold is released to erase it."

// ErasureWithheld is what a DSAR erasure did not touch because a legal hold
// was in force, and why. While a hold is in force erasure keeps everything
// of the person's: a regulator or a court asked for the workspace's records
// to stay as they are, and rewriting the name on any of them is altering
// held records. The request does not fail; it is recorded, with these
// counts, and erases nothing.
//
// The counts are per category, named as in ErasedCounts: the rows the same
// request without a hold would have erased, blanked or (adaptive
// escalations) deleted.
//
// The hold's own reason text is deliberately not copied here: this record
// is read back into the person's own DSAR export, and the reason for a hold
// (often an investigation of them) is not theirs to read from it.
type ErasureWithheld struct {
	Reason string `json:"reason"`
	// HoldSince is when the hold in force at erasure was set.
	HoldSince time.Time `json:"hold_since"`

	Events               int `json:"events"`
	Incidents            int `json:"incidents"`
	IncidentNotes        int `json:"incident_notes"`
	ApprovalRequests     int `json:"approval_requests"`
	ExceptionGrants      int `json:"exception_grants"`
	FalsePositiveReports int `json:"false_positive_reports"`
	AdaptiveEscalations  int `json:"adaptive_escalations"`
	TamperReports        int `json:"tamper_reports"`
	CleanupTasks         int `json:"cleanup_tasks"`
	RemoteSessions       int `json:"remote_sessions"`
	AITranscripts        int `json:"ai_transcripts"`
	RiskFirstSeen        int `json:"risk_first_seen"`

	Note string `json:"note"`
	// HoldScope is the scope of the hold that kept the rows: "workspace" or
	// "scoped" (0214). Empty on records written before scoped holds.
	HoldScope string `json:"hold_scope,omitempty"`
}

// erasureWithheldScopedNote is erasureWithheldNote for a scoped hold.
const erasureWithheldScopedNote = "A legal hold naming this person, or a person or device one of their records relates to, " +
	"was in force, so nothing was erased. Every row this request would have erased or blanked was kept " +
	"as it is, and is counted here. Request erasure again once the hold is released to erase it."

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
// While the tenant has a legal hold in force (0120), erasure erases nothing
// of the person's, in any table below: each statement is run as a count over
// the same rows instead (see subjectErasureSteps). The counts, the reason
// "legal_hold" and when the hold was set are returned in
// ErasedCounts.Withheld and stored with the erasure record
// (dsar_erasures.withheld); ErasedCounts' own counts are then all zero.
// Nothing is queued for later: once the hold is released, a new erasure
// request for the identifier erases as usual.
//
// Every statement runs inside the one db.InTenant transaction, so a caller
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
		// Read under a share lock: releasing (or refreshing) the hold waits
		// for this erasure to commit, so the record never says "kept because
		// of a hold" about a hold that was released before the rows were
		// read.
		var (
			since    time.Time
			scope    string
			people   []string
			devices  []uuid.UUID
			withheld ErasureWithheld
		)
		err := tx.QueryRow(ctx, `
			select held_at, scope, people, device_ids from legal_holds where tenant_id = $1 for share`,
			tenantID).Scan(&since, &scope, &people, &devices)
		held := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read legal hold: %w", err)
		}
		// A scoped hold (0214) keeps everything of the person when it names
		// them, or when ANY record this erasure would touch relates to a
		// person or device the hold names: an event, archived event or
		// incident from a held device, an exception request or grant filed
		// there, a tamper report, clean-up task or remote session on it, a
		// note on a held person's or held device's incident, an incident
		// handled by a held person, and so on (each step's reach). Erasing
		// the name on any one of those would alter a held record, so the
		// whole request is withheld, as under a workspace hold. A person the
		// hold does not reach is erased as usual.
		note := erasureWithheldNote
		steps := subjectErasureSteps(identifier, &counts, &withheld)
		if held && scope == LegalHoldScoped {
			note = erasureWithheldScopedNote
			// The hold names people by whatever form it was given; records
			// carry the form the endpoint reported. Every form the
			// workspace's mapping ties to a held person is that person
			// (heldIdentityForms), and so is their bare login, in doubt:
			// a hold that keeps a namesake's records too errs the safe way.
			domains, err := IdentityDomainsTx(ctx, tx)
			if err != nil {
				return fmt.Errorf("read identity domains: %w", err)
			}
			people = heldIdentityForms(people, domains)
			named := false
			// The identifier's own mapped forms, without its bare login: an
			// unmapped SUBSID\jdoe is not jdoe@corp.example's to hold.
			for _, f := range policy.IdentityForms(identifier, domains) {
				if slices.Contains(people, f) {
					named = true
					break
				}
			}
			if !named && len(devices) > 0 {
				// Events and incidents from a held device, matched without
				// regard to case: a differently-cased copy of the address is
				// still this person's record.
				if err := tx.QueryRow(ctx, `
					select exists (select 1 from events e
					               where (lower(e.actor_user) = lower($1) or lower(e.unverified_mailbox) = lower($1))
					                 and e.device_id = any($2))
					    or exists (select 1 from events_archive e
					               where (lower(e.actor_user) = lower($1) or lower(e.unverified_mailbox) = lower($1))
					                 and e.device_id = any($2))
					    or exists (select 1 from incidents i
					               where lower(i.user_ref) = lower($1) and i.device_id = any($2))`,
					identifier, devices).Scan(&named); err != nil {
					return fmt.Errorf("read scoped legal hold: %w", err)
				}
			}
			// Then every record the erasure would change, step by step.
			for _, step := range steps {
				if named {
					break
				}
				if err := tx.QueryRow(ctx, step.reachSQL(), step.reachArgs(devices, people)...).Scan(&named); err != nil {
					return fmt.Errorf("read scoped legal hold over %s: %w", step.table, err)
				}
			}
			held = named
		}

		withheld.Reason, withheld.HoldSince, withheld.Note = ErasureWithheldLegalHold, since, note
		if held {
			withheld.HoldScope = scope
		}
		for _, step := range steps {
			if held {
				// +=: two steps can share one counter (events.actor_user and
				// events.unverified_mailbox both count as kept events).
				var kept int
				if err := tx.QueryRow(ctx, step.countSQL(), step.args...).Scan(&kept); err != nil {
					return fmt.Errorf("count held %s: %w", step.table, err)
				}
				*step.withheld += kept
				continue
			}
			tag, err := tx.Exec(ctx, step.eraseSQL(), append(step.args, step.setArgs...)...)
			if err != nil {
				return fmt.Errorf("erase %s: %w", step.table, err)
			}
			*step.erased += int(tag.RowsAffected())
		}
		if held {
			counts.Withheld = &withheld
		} else {
			// The request log (0214) names the person on their earlier
			// requests; a completed erasure takes the name off them too.
			if _, err := tx.Exec(ctx, `
				update dsar_requests set subject = null
				where subject_hash = $1 and subject is not null`,
				SubjectHash(tenantID, identifier)); err != nil {
				return fmt.Errorf("blank request log: %w", err)
			}
		}
		return recordErasureTx(ctx, tx, tenantID, identifier, by, counts)
	})
	if err != nil {
		return ErasedCounts{}, fmt.Errorf("store: erase subject data: %w", err)
	}
	return counts, nil
}

// heldIdentityForms widens a scoped hold's people to every form that may be
// them, lower-cased and de-duplicated: each as written, the forms the
// workspace's NetBIOS mapping ties to it (policy.IdentityForms: jdoe@corp.
// example <-> CORP\jdoe when CORP is mapped to corp.example), and the bare
// login. The bare login is the doubt case: policy matching never counts it
// (a carve-out must not widen), but a hold must not narrow, so a record
// under a bare "jdoe" is kept for jdoe@corp.example's hold. An unmapped
// DOMAIN\name of someone else (SUBSID\jdoe) is not added.
func heldIdentityForms(people []string, domains policy.IdentityDomains) []string {
	out := make([]string, 0, len(people)*3)
	add := func(f string) {
		if f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	for _, p := range people {
		for _, f := range policy.IdentityForms(p, domains) {
			add(f)
		}
		add(strings.ToLower(policy.IdentityLogin(p)))
	}
	return out
}

// subjectErasureStep is one statement of an erasure: the rows of one table
// that name the person (where, over args), and what erasure does to them
// (set, over args then setArgs; a delete when set is empty). Under a legal
// hold the same where is only counted, so what the record says was kept is
// exactly what the statement would have changed.
type subjectErasureStep struct {
	table    string // with its alias, e.g. "events e"
	where    string
	args     []any
	set      string
	setArgs  []any
	erased   *int
	withheld *int
	// reach is the predicate, over the same alias, that says a matched row
	// relates to what a scoped legal hold names: %[1]s is the held device
	// ids (uuid[]) and %[2]s the held people (lower-cased text[]). Every
	// step has one, so a new step cannot slip past a scoped hold; a table
	// with no device and no other person says "false" and why.
	reach string
}

// reachSQL asks whether any row this step would change relates to a held
// device or person (see reach).
func (s subjectErasureStep) reachSQL() string {
	reach := s.reach
	if strings.Contains(reach, "%[") {
		reach = fmt.Sprintf(reach, "held.devices", "held.people")
	}
	return fmt.Sprintf(`with held (devices, people) as (select $%d::uuid[], $%d::text[])
		select exists (select 1 from held, `, len(s.args)+1, len(s.args)+2) +
		s.table + ` where (` + s.where + `) and (` + reach + `))`
}

func (s subjectErasureStep) reachArgs(devices []uuid.UUID, people []string) []any {
	if devices == nil {
		devices = []uuid.UUID{}
	}
	if people == nil {
		people = []string{}
	}
	return append(append([]any{}, s.args...), devices, people)
}

func (s subjectErasureStep) countSQL() string {
	return `select count(*) from ` + s.table + ` where ` + s.where
}

func (s subjectErasureStep) eraseSQL() string {
	if s.set == "" {
		return `delete from ` + s.table + ` where ` + s.where
	}
	return `update ` + s.table + ` set ` + s.set + ` where ` + s.where
}

// subjectErasureSteps is every statement EraseSubjectDataBy runs, in order:
// the Phase 2-5 tables first (subjectExtraErasureSteps; the person's
// employee reports are found through their events, so their comments are
// erased while the events still name the person), then the identifying
// columns and exception_grants.actor_user.
//
// The two events columns share one counter on purpose: actor_user is what
// a real sender is recorded as, unverified_mailbox the claimed address of a
// check whose sender could not be verified (0129) -- both name the person
// for erasure, and a mail-check event names them one way or the other. The
// pp-identity branch counted them together for the same reason; the step
// form keeps that with the += in the loop above.
func subjectErasureSteps(identifier string, erased *ErasedCounts, withheld *ErasureWithheld) []subjectErasureStep {
	column := func(table, alias, col, reach string, erased, withheld *int) subjectErasureStep {
		return subjectErasureStep{
			table: table + " " + alias, where: alias + "." + col + ` = $1`, args: []any{identifier},
			set: col + ` = $2`, setArgs: []any{erasedPlaceholder},
			erased: erased, withheld: withheld, reach: reach,
		}
	}
	// incidentReach: the incident is from a held device, is about a held
	// person, or was handled (assigned, resolved) by one.
	incidentReach := func(alias string) string {
		return alias + `.device_id = any(%[1]s) or lower(` + alias + `.user_ref) = any(%[2]s)
			or exists (select 1 from users u
			           where u.id in (` + alias + `.assigned_to, ` + alias + `.resolved_by)
			             and lower(u.email) = any(%[2]s))`
	}
	return append(subjectExtraErasureSteps(identifier, erased, withheld),
		column("events", "e", "actor_user", `e.device_id = any(%[1]s)`, &erased.Events, &withheld.Events),
		column("events", "e", "unverified_mailbox", `e.device_id = any(%[1]s)`, &erased.Events, &withheld.Events),
		// The archive holds the same rows the archiving partition drop moved
		// out of a partition (0133), and it holds them because a hold was in
		// force -- the very situation DSAR erasure records what it kept.
		// Blank the identifying columns on the archived copies too, sharing
		// the events counter: a person's erasure reaches every row that
		// names them, held row or not.
		column("events_archive", "e", "actor_user", `e.device_id = any(%[1]s)`, &erased.Events, &withheld.Events),
		column("events_archive", "e", "unverified_mailbox", `e.device_id = any(%[1]s)`, &erased.Events, &withheld.Events),
		column("incidents", "i", "user_ref", incidentReach("i"), &erased.Incidents, &withheld.Incidents),
		// An analyst's note on a held incident is part of that incident's
		// record: erasing the analyst must not rewrite it.
		column("incident_notes", "n", "author_email", `exists (select 1 from incidents ni
			where ni.id = n.incident_id and (`+incidentReach("ni")+`))`,
			&erased.IncidentNotes, &withheld.IncidentNotes),
		column("approval_requests", "a", "actor_user", `a.device_id = any(%[1]s)
			or exists (select 1 from users u where u.id = a.decided_by and lower(u.email) = any(%[2]s))`,
			&erased.ApprovalRequests, &withheld.ApprovalRequests),
		column("exception_grants", "g", "actor_user", `g.device_id = any(%[1]s)
			or exists (select 1 from users u where u.id in (g.created_by, g.revoked_by) and lower(u.email) = any(%[2]s))`,
			&erased.ExceptionGrants, &withheld.ExceptionGrants),
	)
}
