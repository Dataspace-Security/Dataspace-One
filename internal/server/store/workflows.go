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

// Automation workflows (0523, PRD Part D item 18). The engine and every
// rule about what may run live in internal/server/automation; this file only
// keeps the rows. The two idempotency guarantees are unique indexes
// (automation_runs.run_key, automation_run_targets.idempotency_key), so the
// claims here are inserts that do nothing on conflict.

// Errors callers map to statuses.
var (
	ErrWorkflowNotFound     = errors.New("store: workflow not found")
	ErrWorkflowNameTaken    = errors.New("store: a workflow with that name exists")
	ErrWorkflowVersionStale = errors.New("store: the workflow changed since this version was started")
	ErrWorkflowRunNotFound  = errors.New("store: workflow run not found")
	// ErrWorkflowBusy: a workflow with a run still queued, running or
	// waiting for an approval cannot be deleted; stop the run first.
	ErrWorkflowBusy  = errors.New("store: the workflow has a run in progress")
	ErrPreauthExists = errors.New("store: that action of this version is already pre-authorised")
)

// Workflow is a workflow with its current version.
type Workflow struct {
	ID             uuid.UUID       `json:"id"`
	TenantID       uuid.UUID       `json:"-"`
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Enabled        bool            `json:"enabled"`
	CurrentVersion int             `json:"current_version"`
	Trigger        string          `json:"trigger"`
	EnabledAt      *time.Time      `json:"enabled_at,omitempty"`
	CreatedBy      *uuid.UUID      `json:"created_by,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	Current        WorkflowVersion `json:"current"`
}

// WorkflowVersion is one immutable save.
type WorkflowVersion struct {
	WorkflowID  uuid.UUID       `json:"workflow_id"`
	Version     int             `json:"version"`
	Trigger     string          `json:"trigger"`
	Definition  json.RawMessage `json:"definition"`
	AuthorID    *uuid.UUID      `json:"author_id,omitempty"`
	AuthorEmail string          `json:"author_email"`
	Note        string          `json:"note"`
	CreatedAt   time.Time       `json:"created_at"`
}

// WorkflowPreauth is a narrow pre-authorisation of one R3 action of one
// version.
type WorkflowPreauth struct {
	ID             uuid.UUID `json:"id"`
	WorkflowID     uuid.UUID `json:"workflow_id"`
	Version        int       `json:"version"`
	ActionIndex    int       `json:"action_index"`
	Action         string    `json:"action"`
	MaxTargets     int       `json:"max_targets"`
	GrantedBy      uuid.UUID `json:"granted_by"`
	GrantedByEmail string    `json:"granted_by_email"`
	Reason         string    `json:"reason"`
	CreatedAt      time.Time `json:"created_at"`
}

// WorkflowRun is one execution of one version.
type WorkflowRun struct {
	ID                uuid.UUID       `json:"id"`
	TenantID          uuid.UUID       `json:"-"`
	WorkflowID        uuid.UUID       `json:"workflow_id"`
	WorkflowName      string          `json:"workflow_name"`
	Version           int             `json:"version"`
	RunKey            string          `json:"run_key"`
	Trigger           string          `json:"trigger"`
	Fields            json.RawMessage `json:"fields"`
	TriggeredBy       *uuid.UUID      `json:"triggered_by,omitempty"`
	TriggeredByEmail  string          `json:"triggered_by_email"`
	Status            string          `json:"status"`
	NextStep          int             `json:"next_step"`
	Steps             json.RawMessage `json:"steps"`
	Attempted         int             `json:"attempted"`
	Failures          int             `json:"failures"`
	StopReason        string          `json:"stop_reason"`
	ApprovalRequestID *uuid.UUID      `json:"approval_request_id,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	StartedAt         *time.Time      `json:"started_at,omitempty"`
	FinishedAt        *time.Time      `json:"finished_at,omitempty"`
}

// WorkflowRunTarget is one action's claim on one target.
type WorkflowRunTarget struct {
	StepIndex      int        `json:"step_index"`
	Target         string     `json:"target"`
	TargetLabel    string     `json:"target_label"`
	IdempotencyKey string     `json:"idempotency_key"`
	Status         string     `json:"status"`
	Detail         string     `json:"detail"`
	Verified       bool       `json:"verified"`
	CreatedAt      time.Time  `json:"created_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// WorkflowRunLog is one line of a run's log.
type WorkflowRunLog struct {
	StepIndex *int      `json:"step_index,omitempty"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
	At        time.Time `json:"at"`
}

// Workflow run statuses.
const (
	WorkflowRunQueued          = "queued"
	WorkflowRunRunning         = "running"
	WorkflowRunWaitingApproval = "waiting_approval"
	WorkflowRunSucceeded       = "succeeded"
	WorkflowRunPartial         = "partial"
	WorkflowRunFailed          = "failed"
	WorkflowRunStopped         = "stopped"
	WorkflowRunRefused         = "refused"
	WorkflowRunRejected        = "rejected"
)

const workflowCols = `w.id, w.tenant_id, w.name, w.description, w.enabled, w.current_version, w.trigger,
	w.enabled_at, w.created_by, w.created_at, w.updated_at,
	v.workflow_id, v.version, v.trigger, v.definition, v.author_id, v.author_email, v.note, v.created_at`

func scanWorkflow(row pgx.Row) (Workflow, error) {
	var w Workflow
	var def []byte
	err := row.Scan(&w.ID, &w.TenantID, &w.Name, &w.Description, &w.Enabled, &w.CurrentVersion, &w.Trigger,
		&w.EnabledAt, &w.CreatedBy, &w.CreatedAt, &w.UpdatedAt,
		&w.Current.WorkflowID, &w.Current.Version, &w.Current.Trigger, &def, &w.Current.AuthorID,
		&w.Current.AuthorEmail, &w.Current.Note, &w.Current.CreatedAt)
	w.Current.Definition = def
	return w, err
}

const workflowFrom = ` from automation_workflows w
	join automation_workflow_versions v on v.workflow_id = w.id and v.version = w.current_version and v.tenant_id = w.tenant_id`

func insertWorkflowVersionTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, v WorkflowVersion) error {
	_, err := tx.Exec(ctx, `
		insert into automation_workflow_versions
			(tenant_id, workflow_id, version, trigger, definition, author_id, author_email, note)
		values ($1, $2, $3, $4, $5, $6, $7, $8)`,
		tenantID, v.WorkflowID, v.Version, v.Trigger, []byte(v.Definition), v.AuthorID, v.AuthorEmail, v.Note)
	return err
}

// CreateWorkflow writes a workflow and its first version, switched off,
// with its audit row in the same transaction.
func (db *DB) CreateWorkflow(ctx context.Context, tenantID uuid.UUID, name, description string,
	v WorkflowVersion, audit AuditEntry) (Workflow, error) {

	id := NewID()
	var out Workflow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into automation_workflows (id, tenant_id, name, description, current_version, trigger, created_by)
			values ($1, $2, $3, $4, 1, $5, $6)`, id, tenantID, name, description, v.Trigger, v.AuthorID); err != nil {
			return err
		}
		v.WorkflowID, v.Version = id, 1
		if err := insertWorkflowVersionTx(ctx, tx, tenantID, v); err != nil {
			return err
		}
		audit.TenantID, audit.TargetID = tenantID, id.String()
		if _, err := db.AppendAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		var err error
		out, err = scanWorkflow(tx.QueryRow(ctx, `select `+workflowCols+workflowFrom+` where w.id = $1`, id))
		return err
	})
	if isUniqueViolation(err) {
		return Workflow{}, ErrWorkflowNameTaken
	}
	if err != nil {
		return Workflow{}, fmt.Errorf("store: create workflow: %w", err)
	}
	return out, nil
}

// AddWorkflowVersion writes the next version. base is the version the editor
// started from; ErrWorkflowVersionStale when another was saved since. name
// and description, when set, replace the workflow's.
func (db *DB) AddWorkflowVersion(ctx context.Context, tenantID, workflowID uuid.UUID, base int,
	name, description *string, v WorkflowVersion, audit AuditEntry) (Workflow, error) {

	var out Workflow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var current int
		err := tx.QueryRow(ctx, `select current_version from automation_workflows where id = $1 for update`, workflowID).
			Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrWorkflowNotFound
		}
		if err != nil {
			return err
		}
		if base != current {
			return ErrWorkflowVersionStale
		}
		v.WorkflowID, v.Version = workflowID, current+1
		if err := insertWorkflowVersionTx(ctx, tx, tenantID, v); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update automation_workflows set current_version = $2, trigger = $3, updated_at = now(),
				name = coalesce($4, name), description = coalesce($5, description)
			where id = $1`, workflowID, v.Version, v.Trigger, name, description); err != nil {
			return err
		}
		audit.TenantID, audit.TargetID = tenantID, workflowID.String()
		if _, err := db.AppendAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		out, err = scanWorkflow(tx.QueryRow(ctx, `select `+workflowCols+workflowFrom+` where w.id = $1`, workflowID))
		return err
	})
	if isUniqueViolation(err) {
		return Workflow{}, ErrWorkflowNameTaken
	}
	if errors.Is(err, ErrWorkflowNotFound) || errors.Is(err, ErrWorkflowVersionStale) {
		return Workflow{}, err
	}
	if err != nil {
		return Workflow{}, fmt.Errorf("store: add workflow version: %w", err)
	}
	return out, nil
}

// SetWorkflowEnabled switches a workflow on or off, audited in the same
// transaction. Turning it on stamps enabled_at.
func (db *DB) SetWorkflowEnabled(ctx context.Context, tenantID, workflowID uuid.UUID, enabled bool, audit AuditEntry) (Workflow, error) {
	var out Workflow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update automation_workflows set enabled = $2, updated_at = now(),
				enabled_at = case when $2 and not enabled then now() else enabled_at end
			where id = $1`, workflowID, enabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrWorkflowNotFound
		}
		audit.TenantID, audit.TargetID = tenantID, workflowID.String()
		if _, err := db.AppendAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		out, err = scanWorkflow(tx.QueryRow(ctx, `select `+workflowCols+workflowFrom+` where w.id = $1`, workflowID))
		return err
	})
	if errors.Is(err, ErrWorkflowNotFound) {
		return Workflow{}, err
	}
	if err != nil {
		return Workflow{}, fmt.Errorf("store: set workflow enabled: %w", err)
	}
	return out, nil
}

// DeleteWorkflow removes a workflow with its versions, pre-authorisations
// and finished runs, audited in the same transaction (the audit row keeps
// its name and version). ErrWorkflowBusy while a run is unfinished.
func (db *DB) DeleteWorkflow(ctx context.Context, tenantID, workflowID uuid.UUID, audit AuditEntry) (Workflow, error) {
	var out Workflow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanWorkflow(tx.QueryRow(ctx, `select `+workflowCols+workflowFrom+` where w.id = $1 for update of w`, workflowID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrWorkflowNotFound
		}
		if err != nil {
			return err
		}
		var busy bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from automation_runs
			where workflow_id = $1 and status in ('queued', 'running', 'waiting_approval'))`, workflowID).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrWorkflowBusy
		}
		if _, err := tx.Exec(ctx, `delete from automation_workflows where id = $1`, workflowID); err != nil {
			return err
		}
		audit.TenantID, audit.TargetID = tenantID, workflowID.String()
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if errors.Is(err, ErrWorkflowNotFound) || errors.Is(err, ErrWorkflowBusy) {
		return Workflow{}, err
	}
	if err != nil {
		return Workflow{}, fmt.Errorf("store: delete workflow: %w", err)
	}
	return out, nil
}

// GetWorkflow reads a workflow with its current version.
func (db *DB) GetWorkflow(ctx context.Context, tenantID, workflowID uuid.UUID) (Workflow, error) {
	var out Workflow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanWorkflow(tx.QueryRow(ctx, `select `+workflowCols+workflowFrom+` where w.id = $1`, workflowID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Workflow{}, ErrWorkflowNotFound
	}
	return out, err
}

// ListWorkflows lists a tenant's workflows by name.
func (db *DB) ListWorkflows(ctx context.Context, tenantID uuid.UUID) ([]Workflow, error) {
	return db.queryWorkflows(ctx, tenantID, ` order by w.name`)
}

// EnabledWorkflowsFor lists the switched-on workflows whose current version
// starts on a trigger.
func (db *DB) EnabledWorkflowsFor(ctx context.Context, tenantID uuid.UUID, trigger string) ([]Workflow, error) {
	return db.queryWorkflows(ctx, tenantID, ` where w.enabled and w.trigger = $1 order by w.name`, trigger)
}

func (db *DB) queryWorkflows(ctx context.Context, tenantID uuid.UUID, tail string, args ...any) ([]Workflow, error) {
	var out []Workflow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+workflowCols+workflowFrom+tail, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w, err := scanWorkflow(rows)
			if err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// ScheduledWorkflows lists every tenant's switched-on scheduled workflows,
// for the minute tick. System-scoped: the tick is not any one tenant's.
func (db *DB) ScheduledWorkflows(ctx context.Context, trigger string) ([]Workflow, error) {
	var out []Workflow
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+workflowCols+workflowFrom+` where w.enabled and w.trigger = $1`, trigger)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w, err := scanWorkflow(rows)
			if err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// GetWorkflowVersion reads one version.
func (db *DB) GetWorkflowVersion(ctx context.Context, tenantID, workflowID uuid.UUID, version int) (WorkflowVersion, error) {
	var v WorkflowVersion
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var def []byte
		err := tx.QueryRow(ctx, `
			select workflow_id, version, trigger, definition, author_id, author_email, note, created_at
			from automation_workflow_versions where workflow_id = $1 and version = $2`, workflowID, version).
			Scan(&v.WorkflowID, &v.Version, &v.Trigger, &def, &v.AuthorID, &v.AuthorEmail, &v.Note, &v.CreatedAt)
		v.Definition = def
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkflowVersion{}, ErrWorkflowNotFound
	}
	return v, err
}

// ListWorkflowVersions lists a workflow's versions, newest first.
func (db *DB) ListWorkflowVersions(ctx context.Context, tenantID, workflowID uuid.UUID) ([]WorkflowVersion, error) {
	var out []WorkflowVersion
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select workflow_id, version, trigger, definition, author_id, author_email, note, created_at
			from automation_workflow_versions where workflow_id = $1 order by version desc`, workflowID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v WorkflowVersion
			var def []byte
			if err := rows.Scan(&v.WorkflowID, &v.Version, &v.Trigger, &def, &v.AuthorID, &v.AuthorEmail,
				&v.Note, &v.CreatedAt); err != nil {
				return err
			}
			v.Definition = def
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

// --- Pre-authorisations ---------------------------------------------------------

// CreateWorkflowPreauth records a pre-authorisation, audited in the same
// transaction. ErrPreauthExists when that action of that version already
// has one.
func (db *DB) CreateWorkflowPreauth(ctx context.Context, tenantID uuid.UUID, p WorkflowPreauth, audit AuditEntry) (WorkflowPreauth, error) {
	p.ID = NewID()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			insert into automation_preauthorisations
				(id, tenant_id, workflow_id, version, action_index, action, max_targets, granted_by, granted_by_email, reason)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			returning created_at`,
			p.ID, tenantID, p.WorkflowID, p.Version, p.ActionIndex, p.Action, p.MaxTargets, p.GrantedBy,
			p.GrantedByEmail, p.Reason).Scan(&p.CreatedAt); err != nil {
			return err
		}
		audit.TenantID, audit.TargetID = tenantID, p.WorkflowID.String()
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if isUniqueViolation(err) {
		return WorkflowPreauth{}, ErrPreauthExists
	}
	if err != nil {
		return WorkflowPreauth{}, fmt.Errorf("store: create preauthorisation: %w", err)
	}
	return p, nil
}

// WorkflowPreauths lists the pre-authorisations of one version.
func (db *DB) WorkflowPreauths(ctx context.Context, tenantID, workflowID uuid.UUID, version int) ([]WorkflowPreauth, error) {
	var out []WorkflowPreauth
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, workflow_id, version, action_index, action, max_targets, granted_by, granted_by_email,
				reason, created_at
			from automation_preauthorisations where workflow_id = $1 and version = $2
			order by action_index`, workflowID, version)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p WorkflowPreauth
			if err := rows.Scan(&p.ID, &p.WorkflowID, &p.Version, &p.ActionIndex, &p.Action, &p.MaxTargets,
				&p.GrantedBy, &p.GrantedByEmail, &p.Reason, &p.CreatedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// --- Runs -----------------------------------------------------------------------

const workflowRunCols = `r.id, r.tenant_id, r.workflow_id, coalesce(w.name, ''), r.version, r.run_key, r.trigger,
	r.fields, r.triggered_by, r.triggered_by_email, r.status, r.next_step, r.steps, r.attempted, r.failures,
	r.stop_reason, r.approval_request_id, r.created_at, r.started_at, r.finished_at`

const workflowRunFrom = ` from automation_runs r left join automation_workflows w on w.id = r.workflow_id and w.tenant_id = r.tenant_id`

func scanWorkflowRun(row pgx.Row) (WorkflowRun, error) {
	var r WorkflowRun
	var fields, steps []byte
	err := row.Scan(&r.ID, &r.TenantID, &r.WorkflowID, &r.WorkflowName, &r.Version, &r.RunKey, &r.Trigger,
		&fields, &r.TriggeredBy, &r.TriggeredByEmail, &r.Status, &r.NextStep, &steps, &r.Attempted, &r.Failures,
		&r.StopReason, &r.ApprovalRequestID, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	r.Fields, r.Steps = fields, steps
	return r, err
}

// CreateWorkflowRun queues a run. created is false when a run with the same
// key exists (a re-delivered event, a slot another replica took): the
// existing run is returned and nothing is written.
func (db *DB) CreateWorkflowRun(ctx context.Context, tenantID uuid.UUID, r WorkflowRun) (WorkflowRun, bool, error) {
	if len(r.Fields) == 0 {
		r.Fields = json.RawMessage(`{}`)
	}
	if len(r.Steps) == 0 {
		r.Steps = json.RawMessage(`[]`)
	}
	var (
		out     WorkflowRun
		created bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			insert into automation_runs (id, tenant_id, workflow_id, version, run_key, trigger, fields,
				triggered_by, triggered_by_email, status, steps)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'queued', $10)
			on conflict (tenant_id, run_key) do nothing
			returning id`,
			NewID(), tenantID, r.WorkflowID, r.Version, r.RunKey, r.Trigger, []byte(r.Fields),
			r.TriggeredBy, r.TriggeredByEmail, []byte(r.Steps)).Scan(&id)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// Taken: read the run that holds the key.
			out, err = scanWorkflowRun(tx.QueryRow(ctx, `select `+workflowRunCols+workflowRunFrom+
				` where r.run_key = $1`, r.RunKey))
			return err
		case err != nil:
			return err
		}
		created = true
		out, err = scanWorkflowRun(tx.QueryRow(ctx, `select `+workflowRunCols+workflowRunFrom+` where r.id = $1`, id))
		return err
	})
	if err != nil {
		return WorkflowRun{}, false, fmt.Errorf("store: create workflow run: %w", err)
	}
	return out, created, nil
}

// ClaimWorkflowRuns claims queued runs across every tenant, with a lease.
// System-scoped and a locked update, so replicas split the queue.
func (db *DB) ClaimWorkflowRuns(ctx context.Context, lease time.Duration, limit int) ([]WorkflowRun, error) {
	var ids []struct{ tenant, id uuid.UUID }
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update automation_runs r
			set claimed_until = now() + $1::interval,
				started_at = coalesce(r.started_at, now())
			where r.id in (
				select id from automation_runs
				where status in ('queued', 'running') and (claimed_until is null or claimed_until < now())
				order by created_at
				limit $2
				for update skip locked)
			returning r.tenant_id, r.id`, lease.String(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x struct{ tenant, id uuid.UUID }
			if err := rows.Scan(&x.tenant, &x.id); err != nil {
				return err
			}
			ids = append(ids, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make([]WorkflowRun, 0, len(ids))
	for _, x := range ids {
		r, err := db.GetWorkflowRun(ctx, x.tenant, x.id)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

// WorkflowRunState is what the engine saves as a run moves.
type WorkflowRunState struct {
	Status            string
	NextStep          int
	Steps             json.RawMessage
	Attempted         int
	Failures          int
	StopReason        string
	ApprovalRequestID *uuid.UUID
	Finished          bool
}

// SaveWorkflowRun writes a run's progress. A queued run is released from
// its claim so the loop picks it up again; a finished one is stamped.
func (db *DB) SaveWorkflowRun(ctx context.Context, tenantID, runID uuid.UUID, st WorkflowRunState) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update automation_runs set status = $2, next_step = $3, steps = $4, attempted = $5, failures = $6,
				stop_reason = $7, approval_request_id = $8,
				claimed_until = case when $2 in ('queued', 'running') then claimed_until else null end,
				finished_at = case when $9 then now() else finished_at end
			where id = $1`,
			runID, st.Status, st.NextStep, []byte(st.Steps), st.Attempted, st.Failures,
			clip(st.StopReason, 2000), st.ApprovalRequestID, st.Finished)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrWorkflowRunNotFound
		}
		return nil
	})
}

// ResumeWorkflowRun moves a run waiting on an approval to queued (approved)
// or to a final status (rejected, refused), with its steps as the decision
// left them. False when the run was not waiting on that request: a decision
// delivered twice changes nothing the second time.
func (db *DB) ResumeWorkflowRun(ctx context.Context, tenantID, runID, requestID uuid.UUID, status string,
	steps json.RawMessage, stopReason string) (bool, error) {

	var ok bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update automation_runs set status = $3, steps = $4, claimed_until = null,
				stop_reason = case when $5 = '' then stop_reason else $5 end,
				finished_at = case when $3 = 'queued' then null else now() end
			where id = $1 and approval_request_id = $2 and status = 'waiting_approval'`,
			runID, requestID, status, []byte(steps), clip(stopReason, 2000))
		ok = err == nil && tag.RowsAffected() == 1
		return err
	})
	return ok, err
}

// GetWorkflowRun reads one run.
func (db *DB) GetWorkflowRun(ctx context.Context, tenantID, runID uuid.UUID) (WorkflowRun, error) {
	var out WorkflowRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanWorkflowRun(tx.QueryRow(ctx, `select `+workflowRunCols+workflowRunFrom+` where r.id = $1`, runID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkflowRun{}, ErrWorkflowRunNotFound
	}
	return out, err
}

// WorkflowRunByApproval finds the run waiting on (or once waiting on) an
// approval request.
func (db *DB) WorkflowRunByApproval(ctx context.Context, tenantID, requestID uuid.UUID) (WorkflowRun, error) {
	var out WorkflowRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanWorkflowRun(tx.QueryRow(ctx, `select `+workflowRunCols+workflowRunFrom+
			` where r.approval_request_id = $1`, requestID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkflowRun{}, ErrWorkflowRunNotFound
	}
	return out, err
}

// ListWorkflowRuns lists runs, newest first; a nil workflowID lists every
// workflow's.
func (db *DB) ListWorkflowRuns(ctx context.Context, tenantID uuid.UUID, workflowID *uuid.UUID, limit int) ([]WorkflowRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []WorkflowRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+workflowRunCols+workflowRunFrom+`
			where ($1::uuid is null or r.workflow_id = $1)
			order by r.created_at desc limit $2`, workflowID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanWorkflowRun(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ClaimWorkflowTarget claims one action's target by its idempotency key.
// False when the key was claimed before -- by this run on an earlier pass,
// or by a re-delivery -- in which case the action must not touch the target
// again. The status the earlier claim reached is returned with it.
func (db *DB) ClaimWorkflowTarget(ctx context.Context, tenantID, runID uuid.UUID, step int, target, label, key string) (bool, string, error) {
	var (
		claimed bool
		status  string
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into automation_run_targets (tenant_id, run_id, step_index, target, target_label, idempotency_key)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id, idempotency_key) do nothing`,
			tenantID, runID, step, clip(target, 300), clip(label, 300), key)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			claimed, status = true, "running"
			return nil
		}
		return tx.QueryRow(ctx, `select status from automation_run_targets where idempotency_key = $1`, key).Scan(&status)
	})
	return claimed, status, err
}

// FinishWorkflowTarget records what happened to a claimed target.
func (db *DB) FinishWorkflowTarget(ctx context.Context, tenantID uuid.UUID, key, status, detail string, verified bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update automation_run_targets set status = $2, detail = $3, verified = $4, finished_at = now()
			where idempotency_key = $1`, key, status, clip(detail, 2000), verified)
		return err
	})
}

// WorkflowRunTargets lists a run's target claims in order.
func (db *DB) WorkflowRunTargets(ctx context.Context, tenantID, runID uuid.UUID) ([]WorkflowRunTarget, error) {
	var out []WorkflowRunTarget
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select step_index, target, target_label, idempotency_key, status, detail, verified, created_at, finished_at
			from automation_run_targets where run_id = $1 order by step_index, created_at, target`, runID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t WorkflowRunTarget
			if err := rows.Scan(&t.StepIndex, &t.Target, &t.TargetLabel, &t.IdempotencyKey, &t.Status, &t.Detail,
				&t.Verified, &t.CreatedAt, &t.FinishedAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// AppendWorkflowRunLog adds a line to a run's log.
func (db *DB) AppendWorkflowRunLog(ctx context.Context, tenantID, runID uuid.UUID, step *int, level, message string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into automation_run_logs (tenant_id, run_id, step_index, level, message)
			values ($1, $2, $3, $4, $5)`, tenantID, runID, step, level, clip(message, 2000))
		return err
	})
}

// WorkflowRunLogs reads a run's log in order.
func (db *DB) WorkflowRunLogs(ctx context.Context, tenantID, runID uuid.UUID) ([]WorkflowRunLog, error) {
	var out []WorkflowRunLog
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select step_index, level, message, at from automation_run_logs where run_id = $1 order by id`, runID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l WorkflowRunLog
			if err := rows.Scan(&l.StepIndex, &l.Level, &l.Message, &l.At); err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	return out, err
}
