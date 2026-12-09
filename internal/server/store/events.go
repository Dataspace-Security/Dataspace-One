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
	// UnverifiedMailbox is a sending mailbox the reporter claimed and could
	// not verify (the Outlook add-in's; protocol.Actor.UnverifiedMailbox).
	// Never ActorUser, so never an incident's user. See 0129.
	UnverifiedMailbox string

	ObjectPath   string
	ObjectSize   int64
	ObjectSHA256 string
	DetectedType string
	// TrueType and Disguised: what the file's bytes show it to be, and
	// whether its name claims otherwise (PRD 37, 0440).
	TrueType  string
	Disguised bool
	// PrintPages and PrintVirtual: the print gate's page count and whether
	// the queue writes a file (0540). Zero and false off the print channel.
	PrintPages   int
	PrintVirtual bool

	DestinationKind   string
	DestinationDetail string
	// DestinationVID and DestinationPID identify the model of USB device, and
	// are the only identity an event carries when the device reports no serial.
	// Normalised by the ingest layer; the column constraint in 0025 rejects
	// anything that is not four lowercase hex digits.
	DestinationVID string
	DestinationPID string
	// DestinationAccount is "personal" or "corporate" when the endpoint
	// classified the account the destination was signed in with, "" when it
	// could not or did not say (older agents). See 0152.
	DestinationAccount string

	Label      string
	Confidence float64
	Matches    json.RawMessage
	// Datasets is exact-match results, counts only. The strongest signal the
	// endpoint produces, and until 0014 it never left it.
	Datasets json.RawMessage
	// Fingerprints is document-fingerprint results, the same shape as
	// Datasets for the other exact-content match: counts and a similarity
	// fraction, never the document.
	Fingerprints json.RawMessage
	// UserApplied is true when Label came from an operator's own sidecar
	// label (internal/detection.LabelFloor) rather than from Matches or
	// Datasets -- protocol.Classification's own field, carried on the wire
	// since the label-floor feature shipped but dropped here until 0040.
	UserApplied bool

	Verdict       string
	PolicyID      *uuid.UUID
	PolicyVersion *int
	Enforced      bool
	// AnsweredByTimeout is the flag set by the agent when the enforcement
	// channel let the operation go on a fail-open decision-budget timeout:
	// Enforced is false here, and the verdict is what policy would have
	// done rather than what stopped the operation. See
	// protocol.VerdictSummary.AnsweredByTimeout for the whole rule.
	AnsweredByTimeout bool
	// Redacted and Sanitized say whether a redact_content or
	// sanitize_attachment action actually rewrote the content that left the
	// endpoint -- see protocol.VerdictSummary's own comment for why this is
	// not the same fact as Verdict naming redact_content/sanitize_attachment.
	Redacted  bool
	Sanitized bool
	// PrintStamped is true only when a print-path plugin confirmed the page
	// watermark. False for every job without that ACK. See 0397.
	PrintStamped bool
	// QuarantineID is the endpoint vault entry a quarantine verdict moved the
	// file into; QuarantineError says why it could not (it was still blocked).
	QuarantineID    string
	QuarantineError string
	// EncryptedAs / EncryptError: an encrypt verdict's outcome on the device.
	EncryptedAs  string
	EncryptError string

	AgentVersion string
	// BundleVersion is the policy bundle that decided this event, as the
	// agent reported it. Zero when the agent did not say (older agents);
	// the insert then falls back to the version the device last reported
	// holding. Set to the stored value after the insert. See 0093.
	BundleVersion int64
	Evidence      []byte
	// Transcript is prompt or response text. It is not stored on the event row.
	Transcript string

	// Justification is the business reason a user gave when a policy demanded
	// one, and Declined records that they were asked and refused.
	Justification string
	Declined      bool
	// Approved records that a remote approver granted this exact content on
	// an earlier attempt. See collector.Observation.Approved for why this is
	// never the same fact as Justification.
	Approved bool

	// DedupeKey groups events into one incident. Computed by the ingest layer.
	DedupeKey string
	// Severity is the event's severity, and the severity an incident it
	// opens starts with. SeverityDerived says the server worked it out from
	// the verdict and label (neither the policy nor the agent said), which
	// is the one case IngestEvent raises it to match the risk score: a
	// "log" that scored 85 is not a low-severity event.
	Severity        string
	SeverityDerived bool
	// Incident is only created for events that warrant one.
	CreateIncident bool

	// The rest of the common envelope (PRD 50, 0450). EnvelopeSchema is
	// protocol.Event.Schema as sent. OS and OSVersion fall back to the
	// device record in the insert when empty. Provenance is "observed" or
	// "inferred"; empty is stored as observed.
	EnvelopeSchema  int
	CorrelationID   string
	SourceComponent string
	OS              string
	OSVersion       string
	Provenance      string

	// Policy context and label lifecycle (PRD 3.2, 1.4; 0490, 0491).
	// PolicyContext is the checked protocol.EventContext as JSON, nil for
	// none; the label fields say what set Label and feed file_labels and
	// label_history (RecordEventLabelTx).
	PolicyContext      []byte
	LabelSource        string
	LabelRuleID        string
	LabelInheritedFrom string
}

// ScoreFunc computes a risk score once the incident.s running event count is
// known. It runs inside the ingest transaction, so volume is reflected in the
// score of the event that pushed the count over a threshold.
//
// It returns the derivation as well as the number. That is not a convenience:
// the scorer built an explanation from the first release and the signature here
// could only carry the integer, so it was computed and dropped on every event
// the product has ever ingested. A score an analyst cannot interrogate is a
// score they learn to ignore. The factors are opaque JSON to this package,
// which keeps the store from having to know what a factor is.
type ScoreFunc func(eventCount int) (score int, factors json.RawMessage)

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
	// NewIncident is true when this event opened the incident rather than
	// joining one already open. Notifications and outbound webhooks fire
	// on this or on Reopened, and on neither for the five hundredth event
	// of a burst; a caller wanting "opened or reopened" ors the two rather
	// than reading a third flag that could disagree with them.
	NewIncident bool
	// TrustedActivityID is the trusted-activity entry that kept this event
	// out of the queue: stored, and no incident opened. Nil otherwise.
	TrustedActivityID *uuid.UUID
}

// IngestEvent stores one event and correlates it into an incident.
//
// The whole sequence is one transaction, and the order is what makes retries
// safe:
//
//  1. Insert the event, ON CONFLICT DO NOTHING on (tenant_id, event_id,
//     occurred_at). events is range-partitioned on occurred_at (0076), and a
//     unique index on a partitioned table must contain the partition key, so
//     occurred_at is part of the dedupe key. That is safe because the agent
//     resends a spooled event unchanged, timestamp included. If the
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
		datasets := ev.Datasets
		if len(datasets) == 0 {
			datasets = json.RawMessage("[]")
		}
		fingerprints := ev.Fingerprints
		if len(fingerprints) == 0 {
			fingerprints = json.RawMessage("[]")
		}

		eventUUID := NewID()
		err := tx.QueryRow(ctx, `
			insert into events (
				id, tenant_id, event_id, device_id, occurred_at, channel, operation,
				actor_user, actor_process, object_path, object_size, object_sha256,
				detected_type, destination_kind, destination_detail, label, confidence,
				matches, verdict, policy_id, policy_version, enforced, agent_version, evidence,
				datasets, justification, justification_declined,
				destination_vid, destination_pid, approved, user_applied, fingerprints,
				redacted, sanitized, bundle_version, unverified_mailbox, destination_account,
				answered_by_timeout, print_stamped, quarantine_id, quarantine_error, encrypted_as, encrypt_error,
				envelope_schema, correlation_id, severity, source_component, os, os_version, provenance,
				true_type, disguised, print_pages, print_virtual)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
			        $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32,
			        $33, $34,
			        coalesce(nullif($35::bigint, 0),
			                 (select nullif(bundle_version, 0) from devices where id = $4)),
			        $36, $37, $38, $39, $40, $41, $42, $43,
			        $44, $45, $46, $47,
			        coalesce($48::text, (select nullif(os, '') from devices where id = $4)),
			        coalesce($49::text, (select nullif(os_version, '') from devices where id = $4)),
			        coalesce($50::text, 'observed'),
			        $51, $52, $53, $54)
			on conflict (tenant_id, event_id, occurred_at) do nothing
			returning id, coalesce(bundle_version, 0)`,
			eventUUID, tenantID, ev.EventID, ev.DeviceID, ev.OccurredAt, ev.Channel, ev.Operation,
			nullable(ev.ActorUser), nullable(ev.ActorProcess), nullable(ev.ObjectPath),
			ev.ObjectSize, nullable(ev.ObjectSHA256), nullable(ev.DetectedType),
			nullable(ev.DestinationKind), nullable(ev.DestinationDetail),
			nullable(ev.Label), ev.Confidence, matches, ev.Verdict, ev.PolicyID,
			ev.PolicyVersion, ev.Enforced, nullable(ev.AgentVersion), ev.Evidence,
			datasets, nullable(ev.Justification), ev.Declined,
			nullable(ev.DestinationVID), nullable(ev.DestinationPID), ev.Approved, ev.UserApplied,
			fingerprints, ev.Redacted, ev.Sanitized, ev.BundleVersion,
			nullable(ev.UnverifiedMailbox), nullable(ev.DestinationAccount),
			ev.AnsweredByTimeout, ev.PrintStamped, nullable(ev.QuarantineID), nullable(ev.QuarantineError),
			nullable(ev.EncryptedAs), nullable(ev.EncryptError),
			int16(min(max(ev.EnvelopeSchema, 0), 32767)), nullable(ev.CorrelationID),
			nullable(ev.Severity), nullable(ev.SourceComponent),
			nullable(ev.OS), nullable(ev.OSVersion), nullable(ev.Provenance),
			nullable(ev.TrueType), ev.Disguised, min(max(ev.PrintPages, 0), 1000000), ev.PrintVirtual,
		).Scan(&res.EventUUID, &ev.BundleVersion)

		if errors.Is(err, pgx.ErrNoRows) {
			// Already ingested. Idempotent by construction.
			res.Duplicate = true
			return nil
		}
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		res.Accepted = true

		if err := keepTranscript(ctx, tx, tenantID, res.EventUUID, ev); err != nil {
			return err
		}
		if err := afterEventInsert(ctx, tx, tenantID, res.EventUUID, ev); err != nil {
			return err
		}

		if !ev.CreateIncident {
			return nil
		}

		// Trusted activity: the event is stored above, in full, and opens
		// no incident. See 0103_triage_inbox.sql.
		trusted, err := keptByTrustedActivity(ctx, tx, ev)
		if err != nil {
			return err
		}
		if trusted != nil {
			res.TrustedActivityID = trusted
			return nil
		}

		incidentID, count, reopened, err := correlateIncident(ctx, tx, tenantID, ev)
		if err != nil {
			return err
		}
		res.IncidentID, res.Reopened = &incidentID, reopened
		res.NewIncident = count == 1

		factors := json.RawMessage("[]")
		if score != nil {
			var derived json.RawMessage
			res.RiskScore, derived = score(count)
			if len(derived) > 0 {
				factors = derived
			}
		}

		// A derived severity follows the score as well as the verdict, so the
		// two can never tell an analyst different stories about one event.
		// One the policy or the agent set is left as they set it.
		eventSeverity := ev.Severity
		if ev.SeverityDerived {
			eventSeverity = RaiseSeverityForRisk(ev.Severity, res.RiskScore)
		}
		if _, err := tx.Exec(ctx,
			`update events set incident_id = $2, risk_score = $3, risk_factors = $4,
			        severity = coalesce($6::text, severity)
			 where id = $1 and occurred_at = $5`,
			res.EventUUID, incidentID, res.RiskScore, factors, ev.OccurredAt,
			nullable(eventSeverity)); err != nil {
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
	hours, err := slaHoursIn(ctx, tx, tenantID)
	if err != nil {
		return uuid.Nil, 0, false, err
	}
	slaDueAt := ev.OccurredAt.Add(hours.Duration(severity))

	// The prior CTE reads the incident's status as it was before this statement.
	// RETURNING on an upsert only ever sees post-update values, so asking it
	// whether the status *was* resolved would always answer no -- the SET clause
	// has already changed it. Every part of a statement sees the same snapshot,
	// so the CTE gives the honest before-picture.
	//
	// sla_due_at, escalated_at, and risk_threshold_breached_at follow status: a
	// brand-new incident gets a fresh clock, and reopening a resolved one
	// resets all three, the same as resolution being cleared below -- the SLA
	// and both auto-ticket triggers are promises about the *current* open
	// investigation, not the incident row's whole history. A still-open
	// incident's due time never moves just because another matching event
	// arrived; only reopening restarts it. Missing this for
	// risk_threshold_breached_at specifically was a real gap: MarkRiskThresholdBreached
	// only ever touches a row where the column is still null, so leaving a
	// stale timestamp on reopen would have permanently disarmed the trigger for
	// that incident id, and the auto-ticket note surfaced in the console would
	// have pointed at a ticket attempt from a wholly separate, already-resolved
	// 	episode.
	err = tx.QueryRow(ctx, `
		with prior as (
			select status from incidents where dedupe_key = $3
		), upserted as (
			insert into incidents (
				id, tenant_id, dedupe_key, severity, channel, device_id, user_ref,
				policy_id, policy_version, first_seen, last_seen, event_count, sla_due_at,
				opened_bundle_version)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, 1, $11, nullif($12::bigint, 0))
			on conflict (tenant_id, dedupe_key) do update
			set last_seen    = greatest(incidents.last_seen, excluded.last_seen),
			    first_seen   = least(incidents.first_seen, excluded.first_seen),
			    event_count  = incidents.event_count + 1,
			    status       = case when incidents.status in ('resolved', 'closed') then 'new' else incidents.status end,
			    resolution   = case when incidents.status in ('resolved', 'closed') then null else incidents.resolution end,
			    fp_detector  = case when incidents.status in ('resolved', 'closed') then null else incidents.fp_detector end,
			    fp_cause     = case when incidents.status in ('resolved', 'closed') then null else incidents.fp_cause end,
			    sla_due_at   = case when incidents.status in ('resolved', 'closed') then excluded.sla_due_at else incidents.sla_due_at end,
			    escalated_at = case when incidents.status in ('resolved', 'closed') then null else incidents.escalated_at end,
			    risk_threshold_breached_at = case when incidents.status in ('resolved', 'closed') then null else incidents.risk_threshold_breached_at end,
			    secret_ticket_at = case when incidents.status in ('resolved', 'closed') then null else incidents.secret_ticket_at end,
			    updated_at   = now()
			returning id, event_count
		)
		select upserted.id, upserted.event_count,
		       coalesce((select status from prior) in ('resolved', 'closed'), false)
		from upserted`,
		NewID(), tenantID, ev.DedupeKey, severity, ev.Channel, ev.DeviceID,
		nullable(ev.ActorUser), ev.PolicyID, ev.PolicyVersion, ev.OccurredAt, slaDueAt,
		ev.BundleVersion,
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
	ID         uuid.UUID  `json:"id"`
	EventID    string     `json:"event_id"`
	DeviceID   uuid.UUID  `json:"device_id"`
	IncidentID *uuid.UUID `json:"incident_id,omitempty"`
	OccurredAt time.Time  `json:"occurred_at"`
	ReceivedAt time.Time  `json:"received_at"`
	Channel    string     `json:"channel"`
	Operation  string     `json:"operation"`
	ActorUser  string     `json:"actor_user,omitempty"`
	// UnverifiedMailbox is the sending mailbox the Outlook add-in claimed,
	// which nothing verified. Shown as such, never as the event's user.
	UnverifiedMailbox string `json:"unverified_mailbox,omitempty"`
	ObjectPath        string `json:"object_path,omitempty"`
	Label             string `json:"label,omitempty"`
	// UserApplied is true when Label came from an operator's own sidecar
	// label rather than from Matches or Datasets -- see IncomingEvent's own
	// comment on the field it is stored from.
	UserApplied bool `json:"user_applied,omitempty"`

	// Where it went. Recorded since 0005 and, until now, read back by exactly
	// one query -- the policy simulator's replay. The console's event list did
	// not select these columns and the SIEM feed did not carry them, so an
	// analyst could see that a file holding four hundred Aadhaar numbers was
	// copied and not whether it went to a removable drive, a personal mailbox,
	// or another folder on the same disk. That is the first question anybody
	// asks about a copy.
	//
	// DestinationVID and DestinationPID are the USB vendor and product, four
	// lowercase hex digits (0025). Present only for removable media, and
	// present for plenty of devices whose serial is empty.
	DestinationKind   string `json:"destination_kind,omitempty"`
	DestinationDetail string `json:"destination_detail,omitempty"`
	DestinationVID    string `json:"destination_vid,omitempty"`
	DestinationPID    string `json:"destination_pid,omitempty"`
	// DestinationAccount is "personal" or "corporate" when the endpoint
	// reported which kind of account the destination was signed in with
	// (0152); empty when it did not, which the console shows as nothing.
	DestinationAccount string `json:"destination_account,omitempty"`
	// ObjectSize is the file's size in bytes as the endpoint reported it,
	// stored since 0005 and read back since GA15. Zero when unknown (a
	// prompt, a clipboard paste), never a guess.
	ObjectSize int64 `json:"object_size,omitempty"`

	Matches json.RawMessage `json:"matches"`
	// Datasets is exact-match results: "these are our customers", not "this
	// looks like customer data". Counts only.
	Datasets json.RawMessage `json:"datasets,omitempty"`
	// Fingerprints is document-fingerprint results, the other exact-content
	// match: "this is one of our own known-sensitive documents", not "this
	// looks like one". Counts and a similarity fraction only.
	Fingerprints json.RawMessage `json:"fingerprints,omitempty"`
	Verdict      string          `json:"verdict"`
	Enforced     bool            `json:"enforced"`
	// AnsweredByTimeout: the enforcement channel let this operation go on a
	// fail-open decision-budget timeout, so Enforced is false and the
	// verdict is what policy would have done. 0369.
	AnsweredByTimeout bool `json:"answered_by_timeout,omitempty"`
	// DetectedType is set when the file was not read. The only value the
	// agent writes is extract.ImageNotRead. Empty for a file that was read.
	DetectedType string `json:"detected_type,omitempty"`
	// TrueType is what the file's bytes show it to be, whatever its name;
	// Disguised says the name claims a different type (PRD 37).
	TrueType  string `json:"true_type,omitempty"`
	Disguised bool   `json:"disguised,omitempty"`
	// Redacted and Sanitized say whether a redact_content or
	// sanitize_attachment action actually rewrote the content that left the
	// endpoint, not merely that the policy asked for it -- see
	// protocol.VerdictSummary's own comment.
	Redacted  bool `json:"redacted,omitempty"`
	Sanitized bool `json:"sanitized,omitempty"`
	// PrintStamped: a print-path plugin confirmed the page watermark (0397).
	// False / omitted means the page was not stamped.
	PrintStamped bool `json:"print_stamped,omitempty"`
	// PrintPages and PrintVirtual: see the ingest-side Event (0540).
	PrintPages   int  `json:"print_pages,omitempty"`
	PrintVirtual bool `json:"print_virtual,omitempty"`
	// QuarantineID / QuarantineError: see the ingest-side Event.
	QuarantineID    string `json:"quarantine_id,omitempty"`
	QuarantineError string `json:"quarantine_error,omitempty"`
	EncryptedAs     string `json:"encrypted_as,omitempty"`
	EncryptError    string `json:"encrypt_error,omitempty"`
	RiskScore       int    `json:"risk_score"`
	// RiskFactors is the arithmetic behind RiskScore. The scorer has always
	// produced it; until 0014 nothing kept it, so the console could only show a
	// number an analyst had no way to argue with.
	RiskFactors json.RawMessage `json:"risk_factors,omitempty"`

	// Justification is what the user wrote when a policy demanded a reason, and
	// Declined says they were asked and refused. Not behind the evidence gate:
	// it is a sentence about their own work, not a fragment of the data.
	Justification string `json:"justification,omitempty"`
	Declined      bool   `json:"justification_declined,omitempty"`
	// Approved records that a remote approver granted this exact content on
	// an earlier attempt -- a different fact from Justification, decided by
	// someone other than the person who triggered the operation.
	Approved bool `json:"approved,omitempty"`

	// PolicyID is the policy that decided the event, as the endpoint
	// reported it; nil when none matched. DeviceGroupID is the group the
	// event's device is in now (not when the event happened), nil when it is
	// in none or the device row is gone. Both are filled by ListEvents only,
	// for the console's "Allow this USB device", which starts the rule in the
	// deciding rule's stage and scoped to the device's group.
	PolicyID      *uuid.UUID `json:"policy_id,omitempty"`
	DeviceGroupID *uuid.UUID `json:"device_group_id,omitempty"`
	// PolicyVersion is the version of PolicyID that decided the event, as
	// the endpoint reported it; nil when none matched or it was not said.
	PolicyVersion *int `json:"policy_version,omitempty"`

	// The common envelope (PRD 50, 0450). Read by the console and carried in
	// every SIEM payload. Empty on rows stored before 0450, except
	// Provenance, which those rows hold as "observed".
	EnvelopeSchema  int    `json:"schema,omitempty"`
	CorrelationID   string `json:"correlation_id,omitempty"`
	Severity        string `json:"severity,omitempty"`
	SourceComponent string `json:"source_component,omitempty"`
	OS              string `json:"os,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Provenance      string `json:"provenance,omitempty"`
	AgentVersion    string `json:"agent_version,omitempty"`
	// CorrelatedCount is how many events share CorrelationID, this one
	// included; filled by the console reads only (ListEvents, the grouped
	// page), so the list can say "1 of 40 in this action" without a request
	// per row. Zero when there is no correlation id.
	CorrelatedCount int `json:"correlated_count,omitempty"`
}

// EventFilter narrows the event list.
//
// Every field is a nullable parameter rather than a fragment of SQL, and the
// query below names them all with `$n is null or ...`. That is deliberate: the
// alternative -- building a WHERE clause from whichever filters are set -- is
// how a search box becomes an injection, and it also produces a different
// prepared statement per combination, which defeats the plan cache on the
// busiest read in the product.
type EventFilter struct {
	DeviceID   *uuid.UUID
	IncidentID *uuid.UUID
	Since      *time.Time
	Until      *time.Time
	// Channel and Verdict are closed sets from the policy model, validated by
	// the caller. Empty means no filter.
	Channel string
	Verdict string
	// Channels and Verdicts are the multi-value forms ("Would block" and
	// "Warned" together): any of them matches. Empty means no filter; they
	// combine with Channel and Verdict as an AND, like every other field.
	Channels []string
	Verdicts []string
	// Actor matches the reported user exactly. Exact, not a substring: an
	// analyst asking "what did this person do" wants that person, and a
	// substring quietly answers a different question on a fleet with
	// "a.sharma" and "b.a.sharma".
	Actor string
	// UnverifiedMailbox matches an event's unverified mailbox exactly. Kept
	// apart from Actor on purpose: a claim nobody verified does not answer
	// "what did this person do". The DSAR export uses it to find what was
	// recorded under a person's address.
	UnverifiedMailbox string
	// SelfActor answers "everything recorded about me" for the person's own
	// activity page: events that name them as actor_user, plus events whose
	// unverified mailbox claims their address. The two sides stay labelled --
	// the claimed side still shows as an unverified mailbox, not as the user --
	// this only finds the rows. Never combined with Actor: one is a claim
	// about someone, the other is a self-scope pinned to the caller.
	SelfActor string
	// PathContains is the free-text search, matched case-insensitively against
	// the object path. See the note on the query about what it costs.
	PathContains string

	// Where it went. The three answer different questions and an investigation
	// walks down them in order: "what left over removable media at all", then
	// "what went to devices from a vendor we never approved", then "what went to
	// this exact stick".
	//
	// DestinationKind is the closed vocabulary in policy.DestinationKinds.
	// DestinationVID is four lowercase hex digits and is the one with an index
	// behind it -- 0025 created events_destination_vendor_idx for exactly this
	// query, and until now nothing asked it anything.
	// DestinationDetail matches the stored hostname, serial or path exactly: an
	// analyst pasting a serial off a device wants that device, and a substring
	// search would quietly answer a wider question.
	DestinationKind   string
	DestinationVID    string
	DestinationDetail string

	// MinRisk keeps events at or above a score. Zero means no floor.
	MinRisk int
	// Before pages backwards: only events strictly older than this. Paired with
	// occurred_at ordering, it is a keyset cursor rather than an OFFSET, which
	// stays correct while new events arrive at the head of the list.
	Before *time.Time
	Limit  int
}

// ListEvents returns recent events, newest first.
//
// Note the columns that are absent: evidence is never returned by this path.
// Reading match evidence is a separate, separately permissioned operation,
// because plenty of analysts should see that Aadhaar data moved without being
// able to see any of it.
// EventPageSize clamps a requested page size.
//
// Exported because the handler needs the same number: it decides whether to emit
// a next-page cursor by comparing the rows returned against the page size, and a
// handler working from the raw request while the store applied its own default
// would never emit one on the default page.
func EventPageSize(requested int) int {
	if requested <= 0 || requested > 500 {
		return 100
	}
	return requested
}

// eventColumns is the column list every console read of events selects, in
// scanEvent's order. One list, so the event list, the grouped page and the
// incident timeline cannot drift apart on what an event row carries.
const eventColumns = `id, event_id, device_id, incident_id, occurred_at, received_at,
	       channel, operation, coalesce(actor_user, ''), coalesce(object_path, ''),
	       coalesce(label, ''), matches, datasets, verdict, enforced, risk_score,
	       risk_factors, coalesce(justification, ''), justification_declined,
	       coalesce(destination_kind, ''), coalesce(destination_detail, ''),
	       coalesce(destination_vid, ''), coalesce(destination_pid, ''), approved,
	       user_applied, fingerprints, redacted, sanitized, policy_id,
	       (select d.device_group_id from devices d where d.id = events.device_id),
	       coalesce(unverified_mailbox, ''), coalesce(destination_account, ''),
	       coalesce(object_size, 0), policy_version,
	       answered_by_timeout, coalesce(detected_type, ''), print_stamped,
	       coalesce(quarantine_id, ''), coalesce(quarantine_error, ''),
	       coalesce(encrypted_as, ''), coalesce(encrypt_error, ''),
	       coalesce(envelope_schema, 0), coalesce(correlation_id, ''), coalesce(severity, ''),
	       coalesce(source_component, ''), coalesce(os, ''), coalesce(os_version, ''),
	       provenance, coalesce(agent_version, ''),
	       case when correlation_id is null then 0
	            else (select count(*) from events c where c.correlation_id = events.correlation_id) end,
	       coalesce(true_type, ''), disguised, print_pages, print_virtual`

func scanEvent(rows pgx.Row) (Event, error) {
	var e Event
	err := rows.Scan(&e.ID, &e.EventID, &e.DeviceID, &e.IncidentID,
		&e.OccurredAt, &e.ReceivedAt, &e.Channel, &e.Operation, &e.ActorUser,
		&e.ObjectPath, &e.Label, &e.Matches, &e.Datasets, &e.Verdict, &e.Enforced,
		&e.RiskScore, &e.RiskFactors, &e.Justification, &e.Declined,
		&e.DestinationKind, &e.DestinationDetail,
		&e.DestinationVID, &e.DestinationPID, &e.Approved, &e.UserApplied,
		&e.Fingerprints, &e.Redacted, &e.Sanitized, &e.PolicyID,
		&e.DeviceGroupID, &e.UnverifiedMailbox, &e.DestinationAccount, &e.ObjectSize, &e.PolicyVersion,
		&e.AnsweredByTimeout, &e.DetectedType, &e.PrintStamped, &e.QuarantineID, &e.QuarantineError,
		&e.EncryptedAs, &e.EncryptError,
		&e.EnvelopeSchema, &e.CorrelationID, &e.Severity, &e.SourceComponent, &e.OS, &e.OSVersion,
		&e.Provenance, &e.AgentVersion, &e.CorrelatedCount, &e.TrueType, &e.Disguised,
		&e.PrintPages, &e.PrintVirtual)
	return e, err
}

// eventFilterSQL is EventFilter as one WHERE clause over events, with the
// parameters eventFilterArgs supplies: $1..$13 and $15..$18, $14 being the
// caller's limit. Shared by every read that filters events, so the list, the
// grouped page, its totals and the CSV export answer the same question.
//
// One statement for every combination of filters. `position(... in ...)`
// rather than ILIKE with a caller-built pattern, so no input reaches the
// query as syntax -- a path containing % or _ searches for those characters,
// which is what somebody typing a Windows path expects.
//
// The path search is a sequential scan filtered by the
// (tenant_id, occurred_at desc) index. That is the right trade at a fleet's
// worth of events and the wrong one at a hundred million: the fix then is a
// trigram index on object_path, which is not worth its write cost today.
// See docs/DATA_MODEL.md §3.
const eventFilterSQL = `($1::uuid is null or device_id = $1)
	  and ($2::uuid is null or incident_id = $2)
	  and ($3::timestamptz is null or occurred_at >= $3)
	  and ($4::timestamptz is null or occurred_at <= $4)
	  and ($5::text = '' or channel = $5)
	  and ($6::text = '' or verdict = $6)
	  and ($7::text = '' or actor_user = $7)
	  and ($8::text = '' or position(lower($8) in lower(coalesce(object_path, ''))) > 0)
	  and ($9::int = 0 or risk_score >= $9)
	  and ($10::timestamptz is null or occurred_at < $10)
	  and ($11::text = '' or destination_kind = $11)
	  and ($12::text = '' or destination_vid = $12)
	  and ($13::text = '' or destination_detail = $13)
	  and ($15::text = '' or unverified_mailbox = $15)
	  and ($16::text = ''
		or coalesce(actor_user, '') = $16 or coalesce(unverified_mailbox, '') = $16)
	  and (coalesce(cardinality($17::text[]), 0) = 0 or channel = any($17::text[]))
	  and (coalesce(cardinality($18::text[]), 0) = 0 or verdict = any($18::text[]))`

func eventFilterArgs(f EventFilter, limit int) []any {
	channels, verdicts := f.Channels, f.Verdicts
	if channels == nil {
		channels = []string{}
	}
	if verdicts == nil {
		verdicts = []string{}
	}
	return []any{f.DeviceID, f.IncidentID, f.Since, f.Until,
		f.Channel, f.Verdict, f.Actor, f.PathContains, f.MinRisk, f.Before,
		f.DestinationKind, f.DestinationVID, f.DestinationDetail,
		limit, f.UnverifiedMailbox, f.SelfActor, channels, verdicts}
}

func (db *DB) ListEvents(ctx context.Context, tenantID uuid.UUID, f EventFilter) ([]Event, error) {
	limit := EventPageSize(f.Limit)

	var out []Event
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+eventColumns+`
			from events
			where `+eventFilterSQL+`
			order by occurred_at desc
			limit $14`, eventFilterArgs(f, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			e, err := scanEvent(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

type Incident struct {
	ID uuid.UUID `json:"id"`
	// Number is the incident's per-tenant record number, shown as INC-1043
	// (0150). Zero only for a row read before the trigger numbered it.
	Number     int64      `json:"number,omitempty"`
	Status     string     `json:"status"`
	Resolution *string    `json:"resolution,omitempty"`
	Severity   string     `json:"severity"`
	RiskScore  int        `json:"risk_score"`
	Channel    string     `json:"channel,omitempty"`
	DeviceID   *uuid.UUID `json:"device_id,omitempty"`
	// Hostname is the device's name, so a person reading an incident sees the
	// machine they know rather than a UUID. Empty when the device row is gone.
	Hostname      string     `json:"hostname,omitempty"`
	UserRef       string     `json:"user_ref,omitempty"`
	PolicyID      *uuid.UUID `json:"policy_id,omitempty"`
	PolicyVersion *int       `json:"policy_version,omitempty"`
	FirstSeen     time.Time  `json:"first_seen"`
	LastSeen      time.Time  `json:"last_seen"`
	EventCount    int        `json:"event_count"`

	// AssignedTo is who owns the investigation; ResolvedBy is who closed it.
	// Separate columns, because they answer different questions and merging
	// them lost the first the moment the second was written.
	AssignedTo    *uuid.UUID `json:"assigned_to,omitempty"`
	AssignedEmail string     `json:"assigned_email,omitempty"`
	ResolvedBy    *uuid.UUID `json:"resolved_by,omitempty"`
	ResolvedEmail string     `json:"resolved_email,omitempty"`
	ResolvedAt    *time.Time `json:"resolved_at,omitempty"`

	// SLADueAt is set when the incident is created or reopened, from the
	// severity it had at that moment -- see slaDuration. EscalatedAt is set
	// once, by the sweep in internal/server/maintenance, the first time it
	// observes the incident still open past SLADueAt; ResolveIncident does
	// not clear it, so a resolved incident keeps the record of having
	// breached its SLA rather than erasing the fact on close.
	SLADueAt    *time.Time `json:"sla_due_at,omitempty"`
	EscalatedAt *time.Time `json:"escalated_at,omitempty"`

	// RiskThresholdBreachedAt is set once, the same "set once, never cleared
	// by ResolveIncident" shape EscalatedAt already has, the first time
	// MarkRiskThresholdBreached observes this incident's risk score at or
	// above its tenant's own configured risk_ticket_threshold.
	RiskThresholdBreachedAt *time.Time `json:"risk_threshold_breached_at,omitempty"`
	// SecretTicketAt is set once when an event on this incident named a
	// secret-shaped detector. Resolve does not clear it. Reopening does.
	// The matched text is not on this struct.
	SecretTicketAt *time.Time `json:"secret_ticket_at,omitempty"`

	// PolicyName is the policy's current name, for the preview; empty when
	// the policy is gone or the incident has none.
	PolicyName string `json:"policy_name,omitempty"`
	// Tags are the analyst's free-form labels, sorted. Never null.
	Tags []string `json:"tags"`
	// FPDetector and FPCause say what misfired, on a false positive only.
	FPDetector string `json:"fp_detector,omitempty"`
	FPCause    string `json:"fp_cause,omitempty"`
	// ManagerEscalatedAt is when the subject's manager was last emailed
	// about this incident.
	ManagerEscalatedAt *time.Time `json:"manager_escalated_at,omitempty"`
	// AttributedUnverifiedMailbox marks an incident opened, before 0129,
	// from an Outlook add-in event that recorded the mailbox the add-in
	// claimed as its user. Nothing verified that address, so UserRef here is
	// a claim, not who did it. Set by 0132's backfill; the incident is not re-pointed.
	AttributedUnverifiedMailbox bool `json:"attributed_unverified_mailbox,omitempty"`

	// The lifecycle of PRD 51 (0451). ReopenCount is how many times a
	// resolved or closed incident has come back, LastReopenedAt when it last
	// did. ClosedAt and ClosedBy are the close: a closed incident keeps its
	// resolution and false-positive detail.
	ReopenCount    int        `json:"reopen_count"`
	LastReopenedAt *time.Time `json:"last_reopened_at,omitempty"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	ClosedBy       *uuid.UUID `json:"closed_by,omitempty"`
}

func (db *DB) ListIncidents(ctx context.Context, tenantID uuid.UUID, status string, limit int) ([]Incident, error) {
	return db.ListIncidentsPage(ctx, tenantID, IncidentListQuery{Status: status, Limit: limit})
}

// IncidentListQuery is one page of the incident list.
type IncidentListQuery struct {
	// Status is a status, "open" (every status but resolved and closed), or
	// empty for all.
	Status string
	// Limit is the page size, 1-500 (100 when out of range); Offset is how
	// many rows of the same order to skip, for "load more".
	Limit  int
	Offset int
	// Org narrows to incidents whose device sits in these units of the
	// tenant structure (0533); a nil field does not narrow.
	Org OrgAssignment
}

// ListIncidentsPage is ListIncidents with "open" and an offset. The order is
// highest risk first, then the most recent, with the id as the tie-break so
// consecutive pages neither repeat nor skip a row.
func (db *DB) ListIncidentsPage(ctx context.Context, tenantID uuid.UUID, q IncidentListQuery) ([]Incident, error) {
	limit, status := q.Limit, q.Status
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := max(q.Offset, 0)

	var out []Incident
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select i.id, i.status, i.resolution, i.severity, i.risk_score, coalesce(i.channel, ''),
			       i.device_id, coalesce(d.hostname, ''), coalesce(i.user_ref, ''), i.policy_id, i.policy_version,
			       i.first_seen, i.last_seen, i.event_count,
			       i.assigned_to, coalesce(a.email, ''),
			       i.resolved_by, coalesce(rb.email, ''), i.resolved_at,
			       i.sla_due_at, i.escalated_at, i.risk_threshold_breached_at, i.secret_ticket_at,
			       coalesce(pol.name, ''),
			       array(select t.tag from incident_tags t
			             where t.tenant_id = i.tenant_id and t.incident_id = i.id order by t.tag),
			       coalesce(i.fp_detector, ''), coalesce(i.fp_cause, ''), i.manager_escalated_at,
			       i.attributed_unverified_mailbox, coalesce(i.number, 0),
			       i.reopen_count, i.last_reopened_at, i.closed_at, i.closed_by
			from incidents i
			left join users a on a.id = i.assigned_to
			left join users rb on rb.id = i.resolved_by
			left join devices d on d.id = i.device_id
			left join policies pol on pol.id = i.policy_id
			where ($1 = '' or i.status = $1 or ($1 = 'open' and i.status not in ('resolved', 'closed')))
			  and ($4::uuid is null or d.business_unit_id = $4)
			  and ($5::uuid is null or d.department_id = $5)
			  and ($6::uuid is null or d.location_id = $6)
			order by i.risk_score desc, i.last_seen desc, i.id
			limit $2 offset $3`, status, limit, offset,
			q.Org.BusinessUnitID, q.Org.DepartmentID, q.Org.LocationID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var i Incident
			if err := rows.Scan(&i.ID, &i.Status, &i.Resolution, &i.Severity, &i.RiskScore,
				&i.Channel, &i.DeviceID, &i.Hostname, &i.UserRef, &i.PolicyID, &i.PolicyVersion,
				&i.FirstSeen, &i.LastSeen, &i.EventCount,
				&i.AssignedTo, &i.AssignedEmail,
				&i.ResolvedBy, &i.ResolvedEmail, &i.ResolvedAt,
				&i.SLADueAt, &i.EscalatedAt, &i.RiskThresholdBreachedAt, &i.SecretTicketAt,
				&i.PolicyName, &i.Tags, &i.FPDetector, &i.FPCause, &i.ManagerEscalatedAt,
				&i.AttributedUnverifiedMailbox, &i.Number,
				&i.ReopenCount, &i.LastReopenedAt, &i.ClosedAt, &i.ClosedBy); err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	return out, err
}

// GetIncident reads one incident by id, the single-row counterpart to
// ListIncidents -- added for the breach-notification draft
// (internal/server/compliance), which needs one incident's full detail
// rather than a page of them.
func (db *DB) GetIncident(ctx context.Context, tenantID, incidentID uuid.UUID) (Incident, error) {
	var i Incident
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select i.id, i.status, i.resolution, i.severity, i.risk_score, coalesce(i.channel, ''),
			       i.device_id, coalesce(d.hostname, ''), coalesce(i.user_ref, ''), i.policy_id, i.policy_version,
			       i.first_seen, i.last_seen, i.event_count,
			       i.assigned_to, coalesce(a.email, ''),
			       i.resolved_by, coalesce(rb.email, ''), i.resolved_at,
			       i.sla_due_at, i.escalated_at, i.risk_threshold_breached_at, i.secret_ticket_at,
			       coalesce(pol.name, ''),
			       array(select t.tag from incident_tags t
			             where t.tenant_id = i.tenant_id and t.incident_id = i.id order by t.tag),
			       coalesce(i.fp_detector, ''), coalesce(i.fp_cause, ''), i.manager_escalated_at,
			       i.attributed_unverified_mailbox, coalesce(i.number, 0),
			       i.reopen_count, i.last_reopened_at, i.closed_at, i.closed_by
			from incidents i
			left join users a on a.id = i.assigned_to
			left join users rb on rb.id = i.resolved_by
			left join devices d on d.id = i.device_id
			left join policies pol on pol.id = i.policy_id
			where i.id = $1`, incidentID,
		).Scan(&i.ID, &i.Status, &i.Resolution, &i.Severity, &i.RiskScore,
			&i.Channel, &i.DeviceID, &i.Hostname, &i.UserRef, &i.PolicyID, &i.PolicyVersion,
			&i.FirstSeen, &i.LastSeen, &i.EventCount,
			&i.AssignedTo, &i.AssignedEmail,
			&i.ResolvedBy, &i.ResolvedEmail, &i.ResolvedAt,
			&i.SLADueAt, &i.EscalatedAt, &i.RiskThresholdBreachedAt, &i.SecretTicketAt,
			&i.PolicyName, &i.Tags, &i.FPDetector, &i.FPCause, &i.ManagerEscalatedAt,
			&i.AttributedUnverifiedMailbox, &i.Number,
			&i.ReopenCount, &i.LastReopenedAt, &i.ClosedAt, &i.ClosedBy)
	})
	if err != nil {
		return Incident{}, err
	}
	return i, nil
}

// ResolveIncident closes an incident with an analyst's verdict.
//
// resolved_by, not assigned_to. Overwriting the owner with whoever clicked the
// button meant "who is investigating this" and "who closed it" were the same
// column, and the first fact was lost the moment the second was written.
func (db *DB) ResolveIncident(ctx context.Context, tenantID, incidentID uuid.UUID, resolution string, by uuid.UUID) error {
	return db.ResolveIncidentAs(ctx, tenantID, incidentID, Resolution{Resolution: resolution}, by)
}

// Resolution is an analyst's verdict and, on a false positive, what misfired.
type Resolution struct {
	Resolution string
	// FPDetector and FPCause are kept only on a false positive; any other
	// resolution stores them as null whatever the caller passed.
	FPDetector string
	FPCause    string
	// Expect, when set, is what the caller last saw; a resolve against an
	// incident that has moved since is refused with *ErrIncidentChanged, so
	// a stale tab cannot overwrite a colleague's verdict.
	Expect IncidentPrecondition
	// Change is the reason, and the system actor when no person is signed
	// in, recorded on the status history row (0451).
	Change IncidentChange
}

// ResolveIncidentAs is ResolveIncident with the false-positive detail.
//
// Any open incident may be resolved, and a resolved one may be resolved again
// to correct its verdict; a closed one may not -- closing is the point after
// which the verdict is final, and changing it means reopening the case first,
// which the history then shows (incidentTransitions).
func (db *DB) ResolveIncidentAs(ctx context.Context, tenantID, incidentID uuid.UUID, res Resolution, by uuid.UUID) error {
	detector, cause := res.FPDetector, res.FPCause
	if res.Resolution != "false_positive" {
		detector, cause = "", ""
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		from, err := lockIncidentFor(ctx, tx, incidentID, res.Expect)
		if err != nil {
			return err
		}
		if from != IncidentResolved && !CanTransitionIncident(from, IncidentResolved) {
			return &ErrIncidentTransition{From: from, To: IncidentResolved, Allowed: IncidentTransitionsFrom(from)}
		}
		if err := bindIncidentChange(ctx, tx, res.Change); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			update incidents
			set status = 'resolved', resolution = $2,
			    fp_detector = $4, fp_cause = $5,
			    resolved_by = $3, resolved_at = now(), updated_at = now()
			where id = $1`,
			incidentID, res.Resolution, by, nullable(detector), nullable(cause))
		return err
	})
}

// EscalatedIncident is one incident EscalateOverdueIncidents just marked, with
// just enough of it to decide whether, and whom, to notify -- not the full
// Incident shape ListIncidents returns, since nothing here reads the rest of
// it.
type EscalatedIncident struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Severity string
	UserRef  string
	Channel  string
	// AssignedTo is nil for an unassigned incident. AssignedEmail is empty in
	// that case too -- there is nobody to notify, and the sweep's caller
	// reads exactly that field to decide.
	AssignedTo    *uuid.UUID
	AssignedEmail string
}

// EscalateOverdueIncidents marks every still-open incident whose SLA has
// passed as escalated, and returns the ones it touched.
//
// System-scoped, not tenant-scoped: this runs from the maintenance sweep in
// internal/server/maintenance, the same as QuarantineStaleDevicesReturning, on a
// schedule with no tenant context of its own -- see that function's own
// reasoning. `escalated_at is null` makes the sweep idempotent: an incident
// already marked stays untouched on every later pass, so escalation happens
// exactly once regardless of how often the sweep runs, and an analyst who
// clears it back to `new` and lets it breach again gets a fresh escalation,
// since correlateIncident's own upsert clears escalated_at on reopen.
//
// A writable CTE rather than a plain UPDATE, so the assignee's email comes
// back in the same statement that does the marking -- a second, separate
// SELECT after the UPDATE would read a database that had moved on, on a
// system-scoped sweep with no transaction boundary tying the two together.
func (db *DB) EscalateOverdueIncidents(ctx context.Context, now time.Time) ([]EscalatedIncident, error) {
	var out []EscalatedIncident
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with escalated as (
				update incidents
				set escalated_at = $1
				where escalated_at is null
				  and sla_due_at is not null
				  and sla_due_at < $1
				  and status not in ('resolved', 'closed')
				returning id, tenant_id, severity, coalesce(user_ref, '') as user_ref,
				          coalesce(channel, '') as channel, assigned_to
			)
			select e.id, e.tenant_id, e.severity, e.user_ref, e.channel,
			       e.assigned_to, coalesce(u.email, '')
			from escalated e
			left join users u on u.id = e.assigned_to`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e EscalatedIncident
			if err := rows.Scan(&e.ID, &e.TenantID, &e.Severity, &e.UserRef,
				&e.Channel, &e.AssignedTo, &e.AssignedEmail); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// RiskThresholdBreach is one incident MarkRiskThresholdBreached just marked
// -- only what autoFileTickets (internal/server/maintenance) needs to look
// the rest up itself, the same minimal shape EscalatedIncident is for the
// identical reason.
type RiskThresholdBreach struct {
	ID       uuid.UUID
	TenantID uuid.UUID
}

// MarkRiskThresholdBreached marks every still-open incident whose risk
// score has reached its own tenant's configured risk_ticket_threshold as
// breached, and returns the ones it touched -- the risk-score-crossing
// trigger docs/features/05-incident-response-risk.md's SOAR-playbooks gap
// names as its second trigger, next to SLA breach, for the one action this
// product already takes (file a ticket).
//
// System-scoped, not tenant-scoped, the same reasoning
// EscalateOverdueIncidents already gives: this runs from the maintenance
// sweep on a schedule with no tenant context of its own, and needs every
// tenant's own threshold in one pass rather than one query per tenant.
// risk_threshold_breached_at is null makes this idempotent exactly the way
// escalated_at already is on the same table: an incident already marked
// stays untouched on every later pass, so a ticket files once per breach,
// not once per sweep interval for as long as the score stays high.
func (db *DB) MarkRiskThresholdBreached(ctx context.Context) ([]RiskThresholdBreach, error) {
	var out []RiskThresholdBreach
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with breached as (
				update incidents i
				set risk_threshold_breached_at = now()
				from tenants t
				where i.tenant_id = t.id
				  and i.risk_threshold_breached_at is null
				  and t.risk_ticket_threshold is not null
				  and i.risk_score >= t.risk_ticket_threshold
				  and i.status not in ('resolved', 'closed')
				returning i.id, i.tenant_id
			)
			select id, tenant_id from breached`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b RiskThresholdBreach
			if err := rows.Scan(&b.ID, &b.TenantID); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// OldestEventAge returns how far back this tenant's event history goes.
//
// Zero when there are no events. Used by the compliance probes to measure
// retention against the documented ceiling rather than assert it: the sweep
// that would enforce that ceiling is not built, so the honest thing is to
// report the number and let the page say whether it is inside the limit.
func (db *DB) OldestEventAge(ctx context.Context, tenantID uuid.UUID) (time.Duration, error) {
	var age *float64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select extract(epoch from now() - min(occurred_at)) from events`).Scan(&age)
	})
	if err != nil {
		return 0, fmt.Errorf("store: oldest event: %w", err)
	}
	if age == nil {
		return 0, nil
	}
	return time.Duration(*age) * time.Second, nil
}

// DataFlowEdge is how much labelled data moved one way -- one label, on one
// channel, toward one kind of destination -- within a time window.
//
// "Labelled" specifically: an event with no label matched no detector, so it
// carries nothing this view calls sensitive, and folding it in would turn a
// map of where sensitive data goes into a map of all activity, which is a
// different and much noisier question.
type DataFlowEdge struct {
	Label           string
	Channel         string
	DestinationKind string
	// Events is every matching event in the window, whatever the verdict.
	Events int64
	// Blocked is the subset a policy actually stopped -- Event.Enforced, not
	// verdict alone, because a block issued while a kill switch or rollout ring
	// held enforcement off is not data that stayed put. Events - Blocked is
	// what the label above understates if read as "how much left": the
	// difference is exposure that was actually prevented, not just logged.
	Blocked int64
	// MaxRisk is the highest-scored event on this edge, not an average: one
	// severe copy on an otherwise quiet path is the reason to look at it, and
	// averaging would bury it under routine ones on the same path.
	MaxRisk  int
	LastSeen time.Time
}

// AggregateDataFlow rolls up labelled events by (label, channel, destination
// kind) since a point in time -- a zero time means the whole history.
//
// No new collection: every column read here has been on the events row since
// ingest first wrote it. This is a different read of data the event list
// already shows one row at a time, aggregated the way an analyst asking
// "where does our sensitive data actually go" needs it, rather than a
// thousand individual copies to add up by eye.
func (db *DB) AggregateDataFlow(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]DataFlowEdge, error) {
	var out []DataFlowEdge
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select label, channel, coalesce(destination_kind, ''),
			       count(*), count(*) filter (where enforced),
			       max(risk_score), max(occurred_at)
			from events
			where label is not null and label != ''
			  and ($1::timestamptz is null or occurred_at >= $1)
			group by label, channel, destination_kind
			order by count(*) desc`,
			nullableTime(since))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e DataFlowEdge
			if err := rows.Scan(&e.Label, &e.Channel, &e.DestinationKind,
				&e.Events, &e.Blocked, &e.MaxRisk, &e.LastSeen); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: aggregate data flow: %w", err)
	}
	return out, nil
}
