package store

import (
	"context"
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
)

// ErrApprovalNotFound is returned by DecideApprovalRequest for an id that
// does not resolve to a pending request in the given tenant.
var ErrApprovalNotFound = errors.New("store: approval request not found or already decided")

// ApprovalRequest is one remote-approval decision, pending or resolved.
type ApprovalRequest struct {
	ID        uuid.UUID `json:"id"`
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
	// Created is true when CreateApprovalRequest filed a new row rather
	// than returning the already-pending one -- what decides whether an
	// approver is notified. Never serialised: it describes one call, not
	// the request.
	Created bool `json:"-"`

	// Deduped is true when CreateApprovalRequest returned an already-pending
	// request instead of filing a new one. Not part of the wire shape: it
	// exists so an outbound notice fires once per request, not once per
	// retry of the prompt that filed it.
	Deduped bool `json:"-"`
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
		RequestedAt: time.Now().UTC(), Status: ApprovalPending,
	}
	minted := req.ID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into approval_requests
				(id, tenant_id, device_id, dedupe_key, channel, actor_user, message, requested_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (tenant_id, device_id, dedupe_key) where status = 'pending'
			do update set requested_at = excluded.requested_at
			returning id, requested_at, (xmax = 0)`,
			req.ID, tenantID, deviceID, dedupeKey, channel, nullable(actorUser), message, req.RequestedAt,
		).Scan(&req.ID, &req.RequestedAt, &req.Created)
	})
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("store: create approval request: %w", err)
	}
	// The upsert returns the existing row's id on conflict, so a returned id
	// other than the one minted above means the request was already pending.
	req.Deduped = req.ID != minted
	return req, nil
}

// GetApprovalRequest reads one request by id -- the agent's status poll and
// the console's detail view.
func (db *DB) GetApprovalRequest(ctx context.Context, tenantID, id uuid.UUID) (ApprovalRequest, error) {
	var req ApprovalRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, device_id, dedupe_key, channel, coalesce(actor_user, ''), message,
			       requested_at, status, decided_at, decided_by, coalesce(note, '')
			from approval_requests
			where tenant_id = $1 and id = $2`, tenantID, id,
		).Scan(&req.ID, &req.DeviceID, &req.DedupeKey, &req.Channel, &req.ActorUser, &req.Message,
			&req.RequestedAt, &req.Status, &req.DecidedAt, &req.DecidedBy, &req.Note)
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
		err := tx.QueryRow(ctx, `
			select id, device_id, dedupe_key, channel, coalesce(actor_user, ''), message,
			       requested_at, status, decided_at, decided_by, coalesce(note, '')
			from approval_requests
			where tenant_id = $1 and device_id = $2 and id = $3`, tenantID, deviceID, id,
		).Scan(&req.ID, &req.DeviceID, &req.DedupeKey, &req.Channel, &req.ActorUser, &req.Message,
			&req.RequestedAt, &req.Status, &req.DecidedAt, &req.DecidedBy, &req.Note)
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
			select id, device_id, dedupe_key, channel, coalesce(actor_user, ''), message,
			       requested_at, status, decided_at, decided_by, coalesce(note, '')
			from approval_requests
			where tenant_id = $1 and status = 'pending'
			order by requested_at
			limit $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var req ApprovalRequest
			if err := rows.Scan(&req.ID, &req.DeviceID, &req.DedupeKey, &req.Channel, &req.ActorUser,
				&req.Message, &req.RequestedAt, &req.Status, &req.DecidedAt, &req.DecidedBy, &req.Note); err != nil {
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

// ListDecidedApprovals returns resolved requests (approved or denied), most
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
			select a.id, a.device_id, a.dedupe_key, a.channel, coalesce(a.actor_user, ''), a.message,
			       a.requested_at, a.status, a.decided_at, a.decided_by, coalesce(u.email, ''),
			       coalesce(a.note, '')
			from approval_requests a
			left join users u on u.id = a.decided_by
			where a.tenant_id = $1 and a.status <> 'pending'
			order by a.decided_at desc
			limit $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var req ApprovalRequest
			if err := rows.Scan(&req.ID, &req.DeviceID, &req.DedupeKey, &req.Channel, &req.ActorUser,
				&req.Message, &req.RequestedAt, &req.Status, &req.DecidedAt, &req.DecidedBy,
				&req.DecidedByEmail, &req.Note); err != nil {
				return err
			}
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
func (db *DB) DecideApprovalRequest(ctx context.Context, tenantID, id uuid.UUID,
	approve bool, decidedBy uuid.UUID, note string) error {

	status := ApprovalDenied
	if approve {
		status = ApprovalApproved
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update approval_requests
			set status = $3, decided_at = now(), decided_by = $4, note = $5
			where tenant_id = $1 and id = $2 and status = 'pending'`,
			tenantID, id, status, decidedBy, nullable(note))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrApprovalNotFound
		}
		return nil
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
