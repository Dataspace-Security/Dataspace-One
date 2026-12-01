package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Approval statuses. A closed set stored as plain text rather than a
// Postgres enum, the same choice device_commands' Kind and events' Verdict
// already made -- adding a new one is a code change, not a migration.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	// ApprovalExpired is a request nobody decided before its expires_at
	// (0160). The operation it asked about stays held.
	ApprovalExpired = "expired"
)

// ErrApprovalNotFound is returned by DecideApprovalRequest for an id that
// does not resolve to a pending request in the given tenant.
var ErrApprovalNotFound = errors.New("store: approval request not found or already decided")

// ApprovalRequest is one remote-approval decision, pending or resolved.
type ApprovalRequest struct {
	ID uuid.UUID `json:"id"`
	// Number is the request's per-tenant record number, shown as REQ-0412
	// (0150).
	Number    int64     `json:"number,omitempty"`
	DeviceID  uuid.UUID `json:"device_id"`
	DedupeKey string    `json:"dedupe_key"`
	Channel   string    `json:"channel"`
	ActorUser string    `json:"actor_user,omitempty"`
	Message   string    `json:"message"`

	RequestedAt time.Time  `json:"requested_at"`
	Status      string     `json:"status"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	DecidedBy   *uuid.UUID `json:"decided_by,omitempty"`
	// Resolved from DecidedBy the same way Device.RetiredByEmail,
	// Incident's own AssignedEmail/ResolvedEmail, and
	// RetentionSettings.UpdatedByEmail already are: a raw id answers
	// nothing on its own, and only ListDecidedApprovals populates this --
	// the pending queue's own DecidedBy is always nil, so there is nothing
	// to resolve there. Empty, not an error, when the account has since
	// been deleted.
	DecidedByEmail string `json:"decided_by_email,omitempty"`
	Note           string `json:"note,omitempty"`

	// Kind is ApprovalKindApproval for an approve verdict's request and
	// ApprovalKindException for a person asking for an exception to the
	// policy that stopped them. Reason and Duration are an exception
	// request's: why, in their words, and the time box asked for. PolicyID
	// is the policy it is an exception to; PolicyName is its current name,
	// resolved on reads and empty once the policy is gone.
	Kind       string     `json:"kind"`
	Reason     string     `json:"reason,omitempty"`
	Duration   string     `json:"duration,omitempty"`
	PolicyID   *uuid.UUID `json:"policy_id,omitempty"`
	PolicyName string     `json:"policy_name,omitempty"`
	// Destination is the host an exception request was about, which an
	// approver may narrow the grant to. GrantedDuration is the time box an
	// approver granted, never longer than Duration.
	Destination string `json:"destination,omitempty"`
	// Operation is the operation an exception request was filed for
	// (upload, paste_out, ...), when the agent said (0242); a single-use
	// grant is spent only on it.
	Operation       string `json:"operation,omitempty"`
	GrantedDuration string `json:"granted_duration,omitempty"`
	// Details are notes the requester added after filing it, oldest first
	// (0171, selfservice.go). Filled by the list reads that show a request to
	// an approver or to its requester; nil elsewhere.
	Details []RequestDetail `json:"details,omitempty"`

	// ExpiresAt is when an undecided request expires (0160): requested_at
	// plus the tenant's expiry window at filing. GrantedOnce marks an
	// approval given as a single-use grant ("Approved once").
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	GrantedOnce bool       `json:"granted_once,omitempty"`
	// EventID is the agent's id for the event recorded when the person was
	// stopped; the fields under it are read from that event on the same
	// device (see approvalFrom), empty when there is none or it has not
	// arrived yet. Detections are counts per detector, never values.
	EventID         string         `json:"event_id,omitempty"`
	ObjectPath      string         `json:"object_path,omitempty"`
	ObjectSize      *int64         `json:"object_size,omitempty"`
	Matches         map[string]int `json:"matches,omitempty"`
	Label           string         `json:"label,omitempty"`
	RiskScore       *int           `json:"risk_score,omitempty"`
	IncidentID      *uuid.UUID     `json:"incident_id,omitempty"`
	EventOccurredAt *time.Time     `json:"event_occurred_at,omitempty"`

	// Deduped is true when CreateApprovalRequest returned an already-pending
	// request instead of filing a new one. Not part of the wire shape: it
	// describes one call, not the request, and exists so an approver is
	// notified and an outbound notice fires once per request, not once per
	// retry of the prompt that filed it.
	Deduped bool `json:"-"`
}

// Request kinds. Plain text in the column, like Status.
const (
	ApprovalKindApproval  = "approval"
	ApprovalKindException = "exception"
)

// approvalColumns is every column an ApprovalRequest is read from, in
// scanApproval's order, over approval_requests aliased a and policies
// left-joined as p (approvalFrom). One list, so a column added later cannot
// be read by one query and silently missing from the next.
const approvalColumns = `a.id, a.device_id, a.dedupe_key, a.channel, coalesce(a.actor_user, ''), a.message,
	       a.requested_at, a.status, a.decided_at, a.decided_by, coalesce(a.note, ''),
	       a.kind, coalesce(a.reason, ''), coalesce(a.duration, ''), a.policy_id, coalesce(p.name, ''),
	       coalesce(a.destination, ''), coalesce(a.granted_duration, ''), coalesce(a.number, 0),
	       a.expires_at, a.granted_once, coalesce(a.event_id, ''), coalesce(a.operation, ''),
	       ev.object_path, ev.object_size, ev.matches, ev.label, ev.risk_score, ev.incident_id, ev.occurred_at`

// approvalFrom joins the event a request names, on the same device only: an
// agent can name only its own events, so a request never borrows another
// device's context. Bounded in time so the lookup prunes event partitions; a
// request is filed minutes after its event and stays pending at most 30 days.
const approvalFrom = `from approval_requests a
	left join policies p on p.tenant_id = a.tenant_id and p.id = a.policy_id
	left join lateral (
		select e.object_path, e.object_size, e.matches, e.label, e.risk_score, e.incident_id, e.occurred_at
		from events e
		where a.event_id is not null and e.tenant_id = a.tenant_id and e.event_id = a.event_id
		  and e.device_id = a.device_id
		  and e.occurred_at >= a.requested_at - interval '31 days'
		  and e.occurred_at <= a.requested_at + interval '1 day'
		order by e.occurred_at
		limit 1
	) ev on true`

func scanApproval(row pgx.Row, extra ...any) (ApprovalRequest, error) {
	var (
		req        ApprovalRequest
		objectPath *string
		label      *string
		matches    []byte
	)
	dest := []any{&req.ID, &req.DeviceID, &req.DedupeKey, &req.Channel, &req.ActorUser, &req.Message,
		&req.RequestedAt, &req.Status, &req.DecidedAt, &req.DecidedBy, &req.Note,
		&req.Kind, &req.Reason, &req.Duration, &req.PolicyID, &req.PolicyName,
		&req.Destination, &req.GrantedDuration, &req.Number,
		&req.ExpiresAt, &req.GrantedOnce, &req.EventID, &req.Operation,
		&objectPath, &req.ObjectSize, &matches, &label, &req.RiskScore, &req.IncidentID, &req.EventOccurredAt}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return req, err
	}
	if objectPath != nil {
		req.ObjectPath = *objectPath
	}
	if label != nil {
		req.Label = *label
	}
	req.Matches = matchCounts(matches)
	return req, nil
}

// filePendingRequest runs insert -- an insert that merges into a pending
// request with the same dedupe key only when it is the same person's --
// first with the key the device sent and, when another person's pending
// request already holds that key, with a key scoped to this person.
//
// The agent puts the person in its dedupe key (internal/agent/browser
// approvals.go), so two people on one machine normally never share one. The
// server does not rely on it: an agent from before that change sends the
// same key for everyone at the machine, and merging there would answer the
// second person with the first person's decision. The pending-dedupe index
// stays (tenant, device, key), so no migration and no replica running the
// previous release disagrees about it; the scoped key only ever names a
// request the plain key could not.
func filePendingRequest(dedupeKey, actorUser string, insert func(key string) error) error {
	err := insert(dedupeKey)
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// The conflict update's WHERE refused: someone else's request.
	return insert(personScopedDedupeKey(dedupeKey, actorUser))
}

// personScopedDedupeKey is dedupeKey made distinct per person, stable so a
// retry finds the request it filed. The device bounds dedupe_key at 200
// bytes; this adds 17.
func personScopedDedupeKey(dedupeKey, actorUser string) string {
	sum := sha256.Sum256([]byte("approval-actor:" + actorUser))
	return dedupeKey + "@" + hex.EncodeToString(sum[:8])
}

// ExceptionRequest is what a device files when a person asks for an
// exception to the policy that stopped them.
type ExceptionRequest struct {
	DedupeKey string
	Channel   string
	ActorUser string
	Message   string
	Reason    string
	Duration  string
	PolicyID  *uuid.UUID
	// Destination is the host the stopped operation was going to.
	Destination string
	// EventID is the agent's id for the event recorded when the person was
	// stopped, or empty (0160).
	EventID string
	// Operation is the stopped operation (collector.Op*), or empty from an
	// older agent (0242).
	Operation string
}

// CreateExceptionRequest files an exception request into the same queue an
// approve verdict's requests go to, deduplicated the same way: the same
// device asking about the same policy and destination while a request is
// still pending gets that request back, refreshed.
//
// Approving one through ApproveException turns it into a grant the device
// enforces (exceptions.go).
func (db *DB) CreateExceptionRequest(ctx context.Context, tenantID, deviceID uuid.UUID, in ExceptionRequest) (ApprovalRequest, error) {
	req := ApprovalRequest{
		ID: NewID(), DeviceID: deviceID, DedupeKey: in.DedupeKey, Channel: in.Channel,
		ActorUser: in.ActorUser, Message: in.Message,
		RequestedAt: time.Now().UTC(), Status: ApprovalPending,
		Kind: ApprovalKindException, Reason: in.Reason, Duration: in.Duration, PolicyID: in.PolicyID,
		Destination: in.Destination, Operation: in.Operation,
	}
	var inserted bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return filePendingRequest(in.DedupeKey, in.ActorUser, func(key string) error {
			req.DedupeKey = key
			return tx.QueryRow(ctx, `
				insert into approval_requests
					(id, tenant_id, device_id, dedupe_key, channel, actor_user, message, requested_at,
					 kind, reason, duration, policy_id, destination, event_id, operation)
				values ($1, $2, $3, $4, $5, $6, $7, $8, 'exception', $9, $10, $11, $12, $13, $14)
				on conflict (tenant_id, device_id, dedupe_key) where status = 'pending'
				do update set requested_at = excluded.requested_at
				where approval_requests.actor_user is not distinct from excluded.actor_user
				returning id, requested_at, (xmax = 0)`,
				req.ID, tenantID, deviceID, key, in.Channel, nullable(in.ActorUser), in.Message,
				req.RequestedAt, in.Reason, in.Duration, in.PolicyID, nullable(in.Destination), nullable(in.EventID),
				nullable(in.Operation),
			).Scan(&req.ID, &req.RequestedAt, &inserted)
		})
	})
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("store: create exception request: %w", err)
	}
	req.Deduped = !inserted
	return req, nil
}

// CreateApprovalRequest files a request for a device's operation, or, if one
// is already pending for the exact same content, returns that request
// unchanged in every field but RequestedAt -- see approval_requests_pending_dedupe_idx.
// A device that retries a still-undecided prompt every few seconds files one
// row for an approver to see, not one per retry.
func (db *DB) CreateApprovalRequest(ctx context.Context, tenantID, deviceID uuid.UUID,
	dedupeKey, channel, actorUser, message string) (ApprovalRequest, error) {

	req := ApprovalRequest{
		ID: NewID(), DeviceID: deviceID, DedupeKey: dedupeKey, Channel: channel,
		ActorUser: actorUser, Message: message,
		RequestedAt: time.Now().UTC(), Status: ApprovalPending, Kind: ApprovalKindApproval,
	}
	// (xmax = 0) is true for a row this statement inserted and false for one
	// the conflict clause updated, which is the one fact the caller needs:
	// was this request already pending?
	var inserted bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return filePendingRequest(dedupeKey, actorUser, func(key string) error {
			req.DedupeKey = key
			return tx.QueryRow(ctx, `
				insert into approval_requests
					(id, tenant_id, device_id, dedupe_key, channel, actor_user, message, requested_at)
				values ($1, $2, $3, $4, $5, $6, $7, $8)
				on conflict (tenant_id, device_id, dedupe_key) where status = 'pending'
				do update set requested_at = excluded.requested_at
				where approval_requests.actor_user is not distinct from excluded.actor_user
				returning id, requested_at, (xmax = 0)`,
				req.ID, tenantID, deviceID, key, channel, nullable(actorUser), message, req.RequestedAt,
			).Scan(&req.ID, &req.RequestedAt, &inserted)
		})
	})
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("store: create approval request: %w", err)
	}
	req.Deduped = !inserted
	return req, nil
}

// GetApprovalRequest reads one request by id -- the agent's status poll and
// the console's detail view.
func (db *DB) GetApprovalRequest(ctx context.Context, tenantID, id uuid.UUID) (ApprovalRequest, error) {
	var req ApprovalRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		req, err = scanApproval(tx.QueryRow(ctx, `
			select `+approvalColumns+`
			`+approvalFrom+`
			where a.tenant_id = $1 and a.id = $2`, tenantID, id))
		return err
	})
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("store: get approval request: %w", err)
	}
	return req, nil
}

// GetApprovalRequestForDevice reads one request, scoped to the device that
// filed it -- the agent's status poll. Unlike GetApprovalRequest, a request
// that exists but belongs to a different device in the same tenant is
// ErrApprovalNotFound, not returned: one device has no legitimate reason to
// learn another's approval status, the same scoping CompleteCommand gives
// device_commands.
func (db *DB) GetApprovalRequestForDevice(ctx context.Context, tenantID, deviceID, id uuid.UUID) (ApprovalRequest, error) {
	var req ApprovalRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		req, err = scanApproval(tx.QueryRow(ctx, `
			select `+approvalColumns+`
			`+approvalFrom+`
			where a.tenant_id = $1 and a.device_id = $2 and a.id = $3`, tenantID, deviceID, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrApprovalNotFound
		}
		return err
	})
	if err != nil {
		if errors.Is(err, ErrApprovalNotFound) {
			return ApprovalRequest{}, err
		}
		return ApprovalRequest{}, fmt.Errorf("store: get approval request for device: %w", err)
	}
	return req, nil
}

// ListPendingApprovals returns undecided requests, oldest first -- the
// console's queue.
func (db *DB) ListPendingApprovals(ctx context.Context, tenantID uuid.UUID, limit int) ([]ApprovalRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []ApprovalRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+approvalColumns+`
			`+approvalFrom+`
			where a.tenant_id = $1 and a.status = 'pending'
			order by a.requested_at
			limit $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			req, err := scanApproval(rows)
			if err != nil {
				return err
			}
			out = append(out, req)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list pending approvals: %w", err)
	}
	return out, nil
}

// ListDecidedApprovals returns resolved requests (approved, denied or expired), most
// recently decided first -- what a request's own DecideApprovalRequest wrote
// becomes unreachable the moment it leaves ListPendingApprovals' queue, and
// this is the only place that decision, and the approver's own note
// justifying it, can be read back. DecidedBy is resolved to an email the
// same way Device.RetiredByEmail and Incident's own
// AssignedEmail/ResolvedEmail already are.
func (db *DB) ListDecidedApprovals(ctx context.Context, tenantID uuid.UUID, limit int) ([]ApprovalRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []ApprovalRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+approvalColumns+`, coalesce(u.email, '')
			`+approvalFrom+`
			left join users u on u.id = a.decided_by
			where a.tenant_id = $1 and a.status <> 'pending'
			order by a.decided_at desc
			limit $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var email string
			req, err := scanApproval(rows, &email)
			if err != nil {
				return err
			}
			req.DecidedByEmail = email
			out = append(out, req)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list decided approvals: %w", err)
	}
	return out, nil
}

// DecideApprovalRequest records an approver's decision. Scoped to a request
// that is still pending: a request already decided, or one that never
// existed in this tenant, both fail with ErrApprovalNotFound -- an approver
// double-clicking Approve should never overwrite a Deny that landed first.
// DecideApprovalRequestTx records the decision inside a transaction the
// caller holds, so the decision and its audit row commit together.
// DecideApprovalRequest is the one-transaction form.
func (db *DB) DecideApprovalRequestTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID,
	approve bool, decidedBy uuid.UUID, note string) error {

	status := ApprovalDenied
	if approve {
		status = ApprovalApproved
	}
	var kind string
	var deviceID uuid.UUID
	err := tx.QueryRow(ctx, `
		update approval_requests
		set status = $3, decided_at = now(), decided_by = $4, note = $5
		where tenant_id = $1 and id = $2 and status = 'pending'
		returning kind, device_id`,
		tenantID, id, status, decidedBy, nullable(note)).Scan(&kind, &deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrApprovalNotFound
	}
	if err != nil {
		return err
	}
	// The person who asked for an exception is told the outcome through
	// their device's exceptions document, so it moves on.
	if kind == ApprovalKindException {
		return bumpExceptionSeqTx(ctx, tx, tenantID, deviceID)
	}
	return nil
}

func (db *DB) DecideApprovalRequest(ctx context.Context, tenantID, id uuid.UUID,
	approve bool, decidedBy uuid.UUID, note string) error {

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.DecideApprovalRequestTx(ctx, tx, tenantID, id, approve, decidedBy, note)
	})
	if err != nil && !errors.Is(err, ErrApprovalNotFound) {
		return fmt.Errorf("store: decide approval request: %w", err)
	}
	return err
}

// ApprovalsDecidedSince lists ids of requests decided after `since`, across
// every tenant -- the same cross-replica fan-out signal CommandsCompletedSince
// gives the console's live-query wait, for an agent's status poll blocked on
// a different replica than the one an approver just answered on.
func (db *DB) ApprovalsDecidedSince(ctx context.Context, since time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from approval_requests where decided_at > $1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: approvals decided since: %w", err)
	}
	return out, nil
}
