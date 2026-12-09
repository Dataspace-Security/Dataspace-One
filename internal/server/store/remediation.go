package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Discovery remediation storage (0550). The workflow -- planning, signing,
// approval, reconciliation of device answers -- is internal/server/remediation;
// this file is rows.

// Remediation actions.
const (
	RemediateEncrypt     = "encrypt"
	RemediateLabel       = "label"
	RemediateMove        = "move"
	RemediateQuarantine  = "quarantine"
	RemediateDelete      = "delete"
	RemediateNotifyOwner = "notify_owner"
)

// ValidRemediationAction reports whether a is an action 0550 accepts.
func ValidRemediationAction(a string) bool {
	switch a {
	case RemediateEncrypt, RemediateLabel, RemediateMove, RemediateQuarantine, RemediateDelete, RemediateNotifyOwner:
		return true
	}
	return false
}

// Remediation action statuses.
const (
	RemediationPendingApproval = "pending_approval"
	RemediationQueued          = "queued"
	RemediationDone            = "done"
	RemediationFailed          = "failed"
	RemediationDenied          = "denied"
	RemediationCancelled       = "cancelled"
	RemediationUndoQueued      = "undo_queued"
	RemediationUndone          = "undone"
	RemediationUndoFailed      = "undo_failed"
)

// Batch statuses.
const (
	BatchPendingApproval = "pending_approval"
	BatchDispatched      = "dispatched"
	BatchDenied          = "denied"
	BatchCancelled       = "cancelled"
)

// ChangeActionDiscoveryDelete is deleting files a discovery scan found. It is
// always two-person: there is no mode to set (0550).
const ChangeActionDiscoveryDelete = "discovery.delete"

// RemediationSettings is the tenant's remediation configuration.
type RemediationSettings struct {
	MoveDestWindows   string     `json:"move_dest_windows"`
	MoveDestMacOS     string     `json:"move_dest_macos"`
	MoveDestLinux     string     `json:"move_dest_linux"`
	UndoDays          int        `json:"undo_days"`
	OwnerDeadlineDays int        `json:"owner_deadline_days"`
	MaxBulkTargets    int        `json:"max_bulk_targets"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
}

// DefaultRemediationSettings mirrors the column defaults in 0550.
func DefaultRemediationSettings() RemediationSettings {
	return RemediationSettings{
		MoveDestWindows: `C:\ProgramData\DSS One\Secure`,
		MoveDestMacOS:   "/Library/Application Support/DSS One/Secure",
		MoveDestLinux:   "/var/lib/dssone/secure",
		UndoDays:        14, OwnerDeadlineDays: 7, MaxBulkTargets: 500,
	}
}

// MoveDestFor is the secure folder for a device's OS, empty for an OS the
// settings do not cover.
func (s RemediationSettings) MoveDestFor(os string) string {
	switch strings.ToLower(os) {
	case "windows":
		return s.MoveDestWindows
	case "darwin", "macos":
		return s.MoveDestMacOS
	case "linux":
		return s.MoveDestLinux
	}
	return ""
}

// GetRemediationSettings reads the tenant's settings, or the defaults.
func (db *DB) GetRemediationSettings(ctx context.Context, tenantID uuid.UUID) (RemediationSettings, error) {
	s := DefaultRemediationSettings()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select move_dest_windows, move_dest_macos, move_dest_linux, undo_days,
			       owner_deadline_days, max_bulk_targets, updated_at
			from remediation_settings`).Scan(&s.MoveDestWindows, &s.MoveDestMacOS, &s.MoveDestLinux,
			&s.UndoDays, &s.OwnerDeadlineDays, &s.MaxBulkTargets, &s.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return s, err
}

// PutRemediationSettings stores the tenant's settings. The caller validated
// them; the schema's checks are the backstop.
func (db *DB) PutRemediationSettings(ctx context.Context, tenantID uuid.UUID, s RemediationSettings, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into remediation_settings (tenant_id, move_dest_windows, move_dest_macos, move_dest_linux,
				undo_days, owner_deadline_days, max_bulk_targets, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, now())
			on conflict (tenant_id) do update set
				move_dest_windows = excluded.move_dest_windows, move_dest_macos = excluded.move_dest_macos,
				move_dest_linux = excluded.move_dest_linux, undo_days = excluded.undo_days,
				owner_deadline_days = excluded.owner_deadline_days, max_bulk_targets = excluded.max_bulk_targets,
				updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, s.MoveDestWindows, s.MoveDestMacOS, s.MoveDestLinux,
			s.UndoDays, s.OwnerDeadlineDays, s.MaxBulkTargets, by)
		return err
	})
}

// RemediationFilter selects findings for a remediation run. Every field
// narrows; an empty filter selects every finding, which the caller bounds.
type RemediationFilter struct {
	Label        string      `json:"label,omitempty"`
	DeviceID     *uuid.UUID  `json:"device_id,omitempty"`
	Dataset      string      `json:"dataset,omitempty"`
	PathContains string      `json:"path_contains,omitempty"`
	FindingIDs   []uuid.UUID `json:"finding_ids,omitempty"`
}

// RemediationTarget is one finding a run would act on, with what the run
// needs to know about its device.
type RemediationTarget struct {
	Finding
	OS string `json:"os"`
	// Busy is a finding with an action already waiting on the device or on
	// an approval: a run skips it rather than queue a second one.
	Busy bool `json:"busy"`
}

// RemediationTargets returns up to limit findings the filter selects, on live
// devices, and how many it selects in all.
func (db *DB) RemediationTargets(ctx context.Context, tenantID uuid.UUID, f RemediationFilter, limit int) ([]RemediationTarget, int, error) {
	if limit <= 0 {
		limit = 1
	}
	var (
		out   []RemediationTarget
		total int
	)
	ids := f.FindingIDs
	if ids == nil {
		ids = []uuid.UUID{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select f.id, f.device_id, coalesce(d.hostname, ''), f.path, f.size_bytes,
			       f.modified_at, f.label, f.matches, f.datasets, f.fingerprints, f.truncated,
			       f.first_seen, f.last_seen, f.user_applied, coalesce(d.os, ''),
			       exists (select 1 from remediation_actions a
			               where a.device_id = f.device_id and a.path = f.path
			                 and a.status in ('queued', 'pending_approval', 'undo_queued')),
			       count(*) over ()
			from discovery_findings f
			join devices d on d.id = f.device_id and d.retired_at is null
			where ($1 = '' or f.label = $1)
			  and ($2::uuid is null or f.device_id = $2::uuid)
			  and ($3 = '' or f.datasets @> jsonb_build_array(jsonb_build_object('dataset', $3::text)))
			  and ($4 = '' or strpos(lower(f.path), lower($4)) > 0)
			  and (cardinality($5::uuid[]) = 0 or f.id = any($5::uuid[]))
			order by f.label desc, f.size_bytes desc, f.id
			limit $6`, f.Label, f.DeviceID, f.Dataset, f.PathContains, ids, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x RemediationTarget
			if err := rows.Scan(&x.ID, &x.DeviceID, &x.Hostname, &x.Path, &x.SizeBytes,
				&x.ModifiedAt, &x.Label, &x.Matches, &x.Datasets, &x.Fingerprints, &x.Truncated,
				&x.FirstSeen, &x.LastSeen, &x.UserApplied, &x.OS, &x.Busy, &total); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: remediation targets: %w", err)
	}
	return out, total, nil
}

// RemediationBatch is one bulk run.
type RemediationBatch struct {
	ID          uuid.UUID         `json:"id"`
	Action      string            `json:"action"`
	Filter      RemediationFilter `json:"filter"`
	TargetCount int               `json:"target_count"`
	Params      json.RawMessage   `json:"params"`
	Reason      string            `json:"reason"`
	Status      string            `json:"status"`
	ApprovalID  *uuid.UUID        `json:"approval_id,omitempty"`
	RequestedBy *uuid.UUID        `json:"requested_by,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}

// RemediationAction is one action on one file: the per-finding history.
type RemediationAction struct {
	ID               uuid.UUID       `json:"id"`
	BatchID          *uuid.UUID      `json:"batch_id,omitempty"`
	FindingID        *uuid.UUID      `json:"finding_id,omitempty"`
	DeviceID         uuid.UUID       `json:"device_id"`
	Hostname         string          `json:"hostname,omitempty"`
	Path             string          `json:"path"`
	Label            string          `json:"label"`
	DataTypes        []string        `json:"data_types"`
	Action           string          `json:"action"`
	Params           json.RawMessage `json:"params"`
	Status           string          `json:"status"`
	CommandID        *uuid.UUID      `json:"command_id,omitempty"`
	ApprovalID       *uuid.UUID      `json:"approval_id,omitempty"`
	CleanupTaskID    *uuid.UUID      `json:"cleanup_task_id,omitempty"`
	ResultPath       string          `json:"result_path,omitempty"`
	QuarantineID     string          `json:"quarantine_id,omitempty"`
	Error            string          `json:"error,omitempty"`
	Reason           string          `json:"reason"`
	RequestedBy      *uuid.UUID      `json:"requested_by,omitempty"`
	RequestedByEmail string          `json:"requested_by_email,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	CompletedAt      *time.Time      `json:"completed_at,omitempty"`
	UndoUntil        *time.Time      `json:"undo_until,omitempty"`
	UndoCommandID    *uuid.UUID      `json:"undo_command_id,omitempty"`
	UndoneAt         *time.Time      `json:"undone_at,omitempty"`
	// Undoable is set on reads: a move or quarantine that is done and still
	// inside its undo window.
	Undoable bool `json:"undoable"`
}

const remediationCols = `a.id, a.batch_id, a.finding_id, a.device_id, coalesce(d.hostname, ''), a.path, a.label,
	a.data_types, a.action, a.params, a.status, a.command_id, a.approval_id, a.cleanup_task_id,
	coalesce(a.result_path, ''), coalesce(a.quarantine_id, ''), coalesce(a.error, ''), a.reason,
	a.requested_by, coalesce(u.email, ''), a.created_at, a.completed_at, a.undo_until, a.undo_command_id, a.undone_at`

const remediationFrom = ` from remediation_actions a
	left join devices d on d.id = a.device_id
	left join users u on u.id = a.requested_by `

func scanRemediation(row pgx.Row, now time.Time) (RemediationAction, error) {
	var a RemediationAction
	err := row.Scan(&a.ID, &a.BatchID, &a.FindingID, &a.DeviceID, &a.Hostname, &a.Path, &a.Label,
		&a.DataTypes, &a.Action, &a.Params, &a.Status, &a.CommandID, &a.ApprovalID, &a.CleanupTaskID,
		&a.ResultPath, &a.QuarantineID, &a.Error, &a.Reason,
		&a.RequestedBy, &a.RequestedByEmail, &a.CreatedAt, &a.CompletedAt, &a.UndoUntil, &a.UndoCommandID, &a.UndoneAt)
	if a.DataTypes == nil {
		a.DataTypes = []string{}
	}
	a.Undoable = a.Status == RemediationDone && (a.Action == RemediateMove || a.Action == RemediateQuarantine) &&
		a.UndoUntil != nil && now.Before(*a.UndoUntil)
	return a, err
}

// CreateRemediation stores a batch (nil for a single action) and its actions
// in one transaction, with the audit entry when one is given.
func (db *DB) CreateRemediation(ctx context.Context, tenantID uuid.UUID, b *RemediationBatch, actions []RemediationAction, audit *AuditEntry) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if b != nil {
			filter, err := json.Marshal(b.Filter)
			if err != nil {
				return err
			}
			params := b.Params
			if len(params) == 0 {
				params = json.RawMessage(`{}`)
			}
			if _, err := tx.Exec(ctx, `
				insert into remediation_batches (id, tenant_id, action, filter, target_count, params,
					reason, status, approval_id, requested_by)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				b.ID, tenantID, b.Action, filter, b.TargetCount, []byte(params), b.Reason, b.Status,
				b.ApprovalID, b.RequestedBy); err != nil {
				return err
			}
		}
		batch := &pgx.Batch{}
		for _, a := range actions {
			params := a.Params
			if len(params) == 0 {
				params = json.RawMessage(`{}`)
			}
			dt := a.DataTypes
			if dt == nil {
				dt = []string{}
			}
			batch.Queue(`
				insert into remediation_actions (id, tenant_id, batch_id, finding_id, device_id, path, label,
					data_types, action, params, status, approval_id, cleanup_task_id, reason, requested_by, error)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, nullif($16, ''))`,
				a.ID, tenantID, a.BatchID, a.FindingID, a.DeviceID, a.Path, a.Label, dt, a.Action,
				[]byte(params), a.Status, a.ApprovalID, a.CleanupTaskID, a.Reason, a.RequestedBy, a.Error)
		}
		if len(actions) > 0 {
			res := tx.SendBatch(ctx, batch)
			for range actions {
				if _, err := res.Exec(); err != nil {
					res.Close()
					return err
				}
			}
			if err := res.Close(); err != nil {
				return err
			}
		}
		if audit != nil {
			audit.TenantID = tenantID
			if _, err := db.AppendAuditTx(ctx, tx, *audit); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetRemediationCommand records the command that carries an action (or its
// undo) and moves the action on.
func (db *DB) SetRemediationCommand(ctx context.Context, tenantID, id, commandID uuid.UUID, undo bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `update remediation_actions set command_id = $2, status = 'queued', error = null where id = $1`
		if undo {
			q = `update remediation_actions set undo_command_id = $2, status = 'undo_queued' where id = $1`
		}
		_, err := tx.Exec(ctx, q, id, commandID)
		return err
	})
}

// FinishRemediation moves an action to a final status. resultPath and qid
// are what the device reported; undoUntil opens the undo window of a done
// move or quarantine.
func (db *DB) FinishRemediation(ctx context.Context, tenantID, id uuid.UUID, status, resultPath, qid, errMsg string, undoUntil *time.Time, by *uuid.UUID) error {
	if len(errMsg) > 2000 {
		errMsg = errMsg[:2000]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update remediation_actions set
				status = $2,
				result_path = coalesce(nullif($3, ''), result_path),
				quarantine_id = coalesce(nullif($4, ''), quarantine_id),
				error = nullif($5, ''),
				completed_at = case when $2 in ('done', 'failed', 'denied', 'cancelled') then now() else completed_at end,
				undo_until = coalesce($6, undo_until),
				undone_at = case when $2 = 'undone' then now() else undone_at end,
				undone_by = case when $2 = 'undone' then coalesce($7, undone_by) else undone_by end
			where id = $1`, id, status, resultPath, qid, errMsg, undoUntil, by)
		return err
	})
}

// SetRemediationUndoneBy records who asked for an undo, before it runs.
func (db *DB) SetRemediationUndoneBy(ctx context.Context, tenantID, id, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update remediation_actions set undone_by = $2 where id = $1`, id, by)
		return err
	})
}

// RemediationListFilter narrows the history.
type RemediationListFilter struct {
	FindingID *uuid.UUID
	DeviceID  *uuid.UUID
	Path      string
	BatchID   *uuid.UUID
	Status    string
	Limit     int
}

// ListRemediationActions returns actions, newest first.
func (db *DB) ListRemediationActions(ctx context.Context, tenantID uuid.UUID, f RemediationListFilter, now time.Time) ([]RemediationAction, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	out := []RemediationAction{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+remediationCols+remediationFrom+`
			where ($1::uuid is null or a.finding_id = $1::uuid
			        or (a.device_id, a.path) = (select device_id, path from discovery_findings where id = $1::uuid))
			  and ($2::uuid is null or a.device_id = $2::uuid)
			  and ($3 = '' or a.path = $3)
			  and ($4::uuid is null or a.batch_id = $4::uuid)
			  and ($5 = '' or a.status = $5)
			order by a.created_at desc, a.id
			limit $6`, f.FindingID, f.DeviceID, f.Path, f.BatchID, f.Status, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanRemediation(rows, now)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ErrRemediationNotFound is an action id the tenant does not have.
var ErrRemediationNotFound = errors.New("store: remediation action not found")

// GetRemediationAction reads one action.
func (db *DB) GetRemediationAction(ctx context.Context, tenantID, id uuid.UUID, now time.Time) (RemediationAction, error) {
	var a RemediationAction
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		a, err = scanRemediation(tx.QueryRow(ctx, `select `+remediationCols+remediationFrom+` where a.id = $1`, id), now)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrRemediationNotFound
	}
	return a, err
}

// GetRemediationBatch reads one batch.
func (db *DB) GetRemediationBatch(ctx context.Context, tenantID, id uuid.UUID) (RemediationBatch, error) {
	var (
		b      RemediationBatch
		filter []byte
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, action, filter, target_count, params, reason, status, approval_id, requested_by, created_at
			from remediation_batches where id = $1`, id).Scan(&b.ID, &b.Action, &filter, &b.TargetCount,
			&b.Params, &b.Reason, &b.Status, &b.ApprovalID, &b.RequestedBy, &b.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return b, ErrRemediationNotFound
	}
	if err != nil {
		return b, err
	}
	_ = json.Unmarshal(filter, &b.Filter)
	return b, nil
}

// SetBatchApproval links a batch and its waiting actions to the change
// approval they wait on.
func (db *DB) SetBatchApproval(ctx context.Context, tenantID, batchID, approvalID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update remediation_batches set approval_id = $2 where id = $1`, batchID, approvalID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update remediation_actions set approval_id = $2 where batch_id = $1`, batchID, approvalID)
		return err
	})
}

// SetBatchStatusTx moves a batch, and its actions still waiting on approval
// to actionStatus when one is given, inside the caller's transaction.
func SetBatchStatusTx(ctx context.Context, tx pgx.Tx, batchID uuid.UUID, status, actionStatus string) error {
	if _, err := tx.Exec(ctx, `update remediation_batches set status = $2 where id = $1`, batchID, status); err != nil {
		return err
	}
	if actionStatus == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `
		update remediation_actions set status = $2,
			completed_at = case when $2 in ('denied', 'cancelled') then now() else completed_at end
		where batch_id = $1 and status = 'pending_approval'`, batchID, actionStatus)
	return err
}

// SetBatchStatus is SetBatchStatusTx in its own transaction.
func (db *DB) SetBatchStatus(ctx context.Context, tenantID, batchID uuid.UUID, status, actionStatus string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return SetBatchStatusTx(ctx, tx, batchID, status, actionStatus)
	})
}

// BatchesWaitingOnClosedApprovals lists batches still pending approval whose
// change approval was denied, cancelled or expired, so the workflow can close
// them: the approval engine knows nothing of remediation.
func (db *DB) BatchesWaitingOnClosedApprovals(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select b.id, c.status from remediation_batches b
			join change_approvals c on c.id = b.approval_id
			where b.status = 'pending_approval' and c.status in ('denied', 'cancelled', 'expired')`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var st string
			if err := rows.Scan(&id, &st); err != nil {
				return err
			}
			out[id] = st
		}
		return rows.Err()
	})
	return out, err
}

// RemediationAnswer is a device's answer to a remediation command, not yet
// applied to its action.
type RemediationAnswer struct {
	ActionID uuid.UUID
	Undo     bool
	Result   json.RawMessage
	Error    string
}

// UnappliedRemediationAnswers lists actions whose command (or undo command)
// the device has answered while the action still says queued.
func (db *DB) UnappliedRemediationAnswers(ctx context.Context, tenantID uuid.UUID) ([]RemediationAnswer, error) {
	var out []RemediationAnswer
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select a.id, a.status = 'undo_queued', c.result, coalesce(c.error, '')
			from remediation_actions a
			join device_commands c on c.id = case when a.status = 'undo_queued' then a.undo_command_id else a.command_id end
			where a.status in ('queued', 'undo_queued') and c.completed_at is not null
			limit 1000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x RemediationAnswer
			if err := rows.Scan(&x.ActionID, &x.Undo, &x.Result, &x.Error); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// ExposureRow is one label's before and after: how many files carried it
// before remediation, how many were remediated (and not undone), how many
// their owners kept with a justification, and how many remain exposed.
type ExposureRow struct {
	Label      string `json:"label"`
	Before     int    `json:"before"`
	Remediated int    `json:"remediated"`
	Kept       int    `json:"kept"`
	Exposed    int    `json:"exposed"`
}

// RemediationExposure is the before/after exposure report. A file counts as
// remediated when its latest encrypt, move, quarantine or delete is done and
// not undone; as kept when its owner justified keeping it; as exposed when it
// is still in the inventory and neither.
func (db *DB) RemediationExposure(ctx context.Context, tenantID uuid.UUID) ([]ExposureRow, error) {
	out := []ExposureRow{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with fixed as (
				select distinct on (device_id, path) device_id, path, label
				from remediation_actions
				where action in ('encrypt', 'move', 'quarantine', 'delete') and status = 'done'
				order by device_id, path, created_at desc
			), kept as (
				select distinct device_id, path from cleanup_tasks where status = 'kept'
			), present as (
				select f.label, f.device_id, f.path,
				       exists (select 1 from fixed x where x.device_id = f.device_id and x.path = f.path) as is_fixed,
				       exists (select 1 from kept k where k.device_id = f.device_id and k.path = f.path) as is_kept
				from discovery_findings f
			), gone as (
				select x.label from fixed x
				where not exists (select 1 from discovery_findings f where f.device_id = x.device_id and f.path = x.path)
			)
			select label,
			       count(*) filter (where not is_fixed and not is_kept) as exposed,
			       count(*) filter (where is_fixed) as fixed_present,
			       count(*) filter (where is_kept and not is_fixed) as kept,
			       0 as fixed_gone
			from present group by label
			union all
			select label, 0, 0, 0, count(*) from gone group by label`)
		if err != nil {
			return err
		}
		defer rows.Close()
		byLabel := map[string]*ExposureRow{}
		var order []string
		for rows.Next() {
			var (
				label                             string
				exposed, fixedHere, kept, fixedGo int
			)
			if err := rows.Scan(&label, &exposed, &fixedHere, &kept, &fixedGo); err != nil {
				return err
			}
			r, ok := byLabel[label]
			if !ok {
				r = &ExposureRow{Label: label}
				byLabel[label] = r
				order = append(order, label)
			}
			r.Exposed += exposed
			r.Kept += kept
			r.Remediated += fixedHere + fixedGo
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, l := range order {
			r := byLabel[l]
			r.Before = r.Exposed + r.Kept + r.Remediated
			out = append(out, *r)
		}
		return nil
	})
	return out, err
}

// --- Owner workflow on clean-up tasks (0550) ----------------------------------

// SetCleanupDeadline sets when the owner should have answered by.
func (db *DB) SetCleanupDeadline(ctx context.Context, tenantID, id uuid.UUID, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update cleanup_tasks set deadline_at = $2 where id = $1`, id, at)
		return err
	})
}

// KeepCleanupTask records the owner's decision to keep the file, with their
// justification. Only an open task can be kept.
func (db *DB) KeepCleanupTask(ctx context.Context, tenantID, id uuid.UUID, justification, via string, by *uuid.UUID) (CleanupTask, error) {
	var t CleanupTask
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update cleanup_tasks set status = 'kept', justification = $2, resolved_at = now(),
				resolved_via = $3, resolved_by = $4
			where id = $1 and status = 'open'`, id, clip(justification, 1000), via, by)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from cleanup_tasks where id = $1)`, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return pgx.ErrNoRows
			}
			return ErrCleanupNotOpen
		}
		t, err = scanCleanupTask(tx.QueryRow(ctx, `select `+cleanupColumns+cleanupFrom+`where t.id = $1`, id))
		return err
	})
	return t, err
}

// ClaimOverdueCleanupTasks marks open tasks past their deadline as escalated
// and returns them. The update is the claim, so two replicas never escalate
// the same task twice.
func (db *DB) ClaimOverdueCleanupTasks(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]CleanupTask, error) {
	var out []CleanupTask
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update cleanup_tasks set escalated_at = $1
			where status = 'open' and escalated_at is null and deadline_at is not null and deadline_at < $1
			returning id`, now)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			t, err := scanCleanupTask(tx.QueryRow(ctx, `select `+cleanupColumns+cleanupFrom+`where t.id = $1`, id))
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return nil
	})
	return out, err
}

// TenantsWithOverdueCleanup lists tenants with an open, unescalated task past
// its deadline, across tenants: a fan-out signal for the sweep, naming no
// task.
func (db *DB) TenantsWithOverdueCleanup(ctx context.Context, now time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct tenant_id from cleanup_tasks
			where status = 'open' and escalated_at is null and deadline_at is not null and deadline_at < $1`, now)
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
	return out, err
}

// LinkRemediationCleanup records the clean-up task an owner action opened.
func (db *DB) LinkRemediationCleanup(ctx context.Context, tenantID, id, taskID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update remediation_actions set cleanup_task_id = $2 where id = $1`, id, taskID)
		return err
	})
}

// TenantsWithOpenRemediation lists tenants with an action waiting on a
// device or an approval: the reconcile sweep's fan-out.
func (db *DB) TenantsWithOpenRemediation(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct tenant_id from remediation_actions
			where status in ('queued', 'undo_queued', 'pending_approval')`)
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
	return out, err
}

// AskCleanupRemediation records that the owner asked the security team to
// secure the file for them, and brings the deadline forward so the next
// escalation picks the task up at once.
func (db *DB) AskCleanupRemediation(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update cleanup_tasks
			set note = 'The owner asked the security team to secure this file.',
			    deadline_at = now() - interval '1 second'
			where id = $1 and status = 'open'`, id)
		return err
	})
}
