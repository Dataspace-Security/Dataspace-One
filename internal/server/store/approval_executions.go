package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Approval executions (0630): the record that an approved request was
// carried out -- the exception grant made, the deployment approved, the
// install requested, the just-in-time grant given -- once.

// Execution sources.
const (
	ExecSourceServiceRequest = "service_request"
	ExecSourceApprovalFlow   = "approval_flow"
)

// Execution statuses.
const (
	ExecRunning = "running"
	ExecDone    = "done"
	// ExecSkipped: approved, but there was nothing the server could do
	// (no device named, no deployment referenced). Not retried.
	ExecSkipped = "skipped"
	// ExecFailed: the feature refused or errored. May be retried.
	ExecFailed = "failed"
)

// execStale is how long a running attempt may go unfinished before another
// may take it over (a server that stopped mid-way).
const execStale = 10 * time.Minute

// ErrNoApprovalExecution means nothing was carried out for that request.
var ErrNoApprovalExecution = errors.New("store: nothing was carried out for that request")

// ApprovalExecution is one approved request's outcome.
type ApprovalExecution struct {
	Source     string     `json:"source"`
	SourceID   uuid.UUID  `json:"source_id"`
	Action     string     `json:"action"`
	Status     string     `json:"status"`
	TargetType string     `json:"target_type,omitempty"`
	TargetIDs  []string   `json:"target_ids"`
	Message    string     `json:"message,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	ExecutedBy *uuid.UUID `json:"executed_by,omitempty"`
	Attempts   int        `json:"attempts"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

const execCols = `source, source_id, action, status, target_type, target_ids, message, expires_at,
	executed_by, attempts, created_at, updated_at`

func scanExec(row pgx.Row) (ApprovalExecution, error) {
	var e ApprovalExecution
	err := row.Scan(&e.Source, &e.SourceID, &e.Action, &e.Status, &e.TargetType, &e.TargetIDs, &e.Message,
		&e.ExpiresAt, &e.ExecutedBy, &e.Attempts, &e.CreatedAt, &e.UpdatedAt)
	if e.TargetIDs == nil {
		e.TargetIDs = []string{}
	}
	return e, err
}

// ClaimApprovalExecution takes the right to carry out an approved request.
// claimed is true for the first attempt, and for a retry of a failed (or
// abandoned) one; false when it was already done or skipped, or another
// attempt is running -- the returned row then says what happened.
func (db *DB) ClaimApprovalExecution(ctx context.Context, tenantID uuid.UUID, source string, sourceID uuid.UUID, action string, by *uuid.UUID) (ApprovalExecution, bool, error) {
	var (
		e       ApprovalExecution
		claimed bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		e, err = scanExec(tx.QueryRow(ctx, `
			insert into approval_executions (tenant_id, source, source_id, action, executed_by)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, source, source_id) do nothing
			returning `+execCols, tenantID, source, sourceID, action, by))
		if err == nil {
			claimed = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		e, err = scanExec(tx.QueryRow(ctx, `select `+execCols+` from approval_executions
			where source = $1 and source_id = $2 for update`, source, sourceID))
		if err != nil {
			return err
		}
		retry := e.Status == ExecFailed || (e.Status == ExecRunning && time.Since(e.UpdatedAt) > execStale)
		if !retry {
			return nil
		}
		e, err = scanExec(tx.QueryRow(ctx, `
			update approval_executions set status = 'running', attempts = attempts + 1, message = '',
				executed_by = coalesce($3, executed_by), updated_at = now()
			where source = $1 and source_id = $2
			returning `+execCols, source, sourceID, by))
		claimed = err == nil
		return err
	})
	if err != nil {
		return ApprovalExecution{}, false, fmt.Errorf("store: claim approval execution: %w", err)
	}
	return e, claimed, nil
}

// FinishApprovalExecution records how a claimed attempt ended.
func (db *DB) FinishApprovalExecution(ctx context.Context, tenantID uuid.UUID, source string, sourceID uuid.UUID,
	status, targetType string, targetIDs []string, message string, expiresAt *time.Time) (ApprovalExecution, error) {
	if targetIDs == nil {
		targetIDs = []string{}
	}
	if r := []rune(message); len(r) > 1000 {
		message = string(r[:1000])
	}
	var e ApprovalExecution
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		e, err = scanExec(tx.QueryRow(ctx, `
			update approval_executions set status = $3, target_type = $4, target_ids = $5, message = $6,
				expires_at = $7, updated_at = now()
			where source = $1 and source_id = $2
			returning `+execCols, source, sourceID, status, targetType, targetIDs, message, expiresAt))
		return err
	})
	if err != nil {
		return ApprovalExecution{}, fmt.Errorf("store: finish approval execution: %w", err)
	}
	return e, nil
}

// GetApprovalExecution reads what was carried out for one request.
func (db *DB) GetApprovalExecution(ctx context.Context, tenantID uuid.UUID, source string, sourceID uuid.UUID) (ApprovalExecution, error) {
	var e ApprovalExecution
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		e, err = scanExec(tx.QueryRow(ctx, `select `+execCols+` from approval_executions
			where source = $1 and source_id = $2`, source, sourceID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalExecution{}, ErrNoApprovalExecution
	}
	return e, err
}

// ApprovalExecutionsFor reads the outcomes of several requests of one
// source, keyed by request id. Requests with none are absent.
func (db *DB) ApprovalExecutionsFor(ctx context.Context, tenantID uuid.UUID, source string, ids []uuid.UUID) (map[uuid.UUID]ApprovalExecution, error) {
	out := map[uuid.UUID]ApprovalExecution{}
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+execCols+` from approval_executions
			where source = $1 and source_id = any($2)`, source, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanExec(rows)
			if err != nil {
				return err
			}
			out[e.SourceID] = e
		}
		return rows.Err()
	})
	return out, err
}

// ExceptionSourceApproval is a grant an approval made (0630): a portal USB
// or DLP-exception request, or an approval-engine request, approved.
const ExceptionSourceApproval = "approval"

// ApprovedGrant is the grant an approved request asks for: one device, one
// or more policies, a time box.
type ApprovedGrant struct {
	DeviceID  uuid.UUID
	PolicyIDs []uuid.UUID
	Duration  string
	By        uuid.UUID
}

// CreateApprovedGrants makes the exception grants an approval decided, in
// one transaction, and moves the device's exceptions document on so it
// picks them up at its next poll. A policy that is not the tenant's is an
// error: nothing is granted against a policy the workspace does not have.
// They expire on the device's own clock like every grant, and can be
// revoked early like every grant (RevokeExceptionGrant).
func (db *DB) CreateApprovedGrants(ctx context.Context, tenantID uuid.UUID, in ApprovedGrant, now time.Time) ([]ExceptionGrant, error) {
	d, ok := ExceptionDuration(in.Duration)
	if !ok {
		return nil, fmt.Errorf("store: %q is not a time box", in.Duration)
	}
	var out []ExceptionGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, pid := range in.PolicyIDs {
			var name string
			if err := tx.QueryRow(ctx, `select name from policies where id = $1`, pid).Scan(&name); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return fmt.Errorf("store: policy %s is not this workspace's", pid)
				}
				return err
			}
			id := NewID()
			if _, err := tx.Exec(ctx, `
				insert into exception_grants (id, tenant_id, device_id, policy_id, policy_name, source,
					duration, starts_at, expires_at, created_by, created_at)
				values ($1, $2, $3, $4, $5, 'approval', $6, $7, $8, $9, $7)`,
				id, tenantID, in.DeviceID, pid, name, in.Duration, now, now.Add(d), in.By); err != nil {
				return err
			}
			g, err := getGrantTx(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return bumpExceptionSeqTx(ctx, tx, tenantID, in.DeviceID)
	})
	if err != nil {
		return nil, fmt.Errorf("store: approved grants: %w", err)
	}
	return out, nil
}
