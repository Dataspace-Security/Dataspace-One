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

// The script library (0114). Rules -- tiers, the lint, who may run what --
// live in internal/server/scripts; this file is rows and nothing else.

// ChangeActionScriptRunHigh is running a high-tier script: always two-person,
// never a tenant setting (0114).
const ChangeActionScriptRunHigh = "script.run.high"

// Script kinds.
const (
	ScriptKindSingle    = "single"
	ScriptKindDetectFix = "detect_fix"
)

// Script run target outcomes; the same list is the check in 0114.
const (
	ScriptOutcomeQueued       = "queued"
	ScriptOutcomeOK           = "ok"
	ScriptOutcomeFailed       = "failed"
	ScriptOutcomeTimedOut     = "timed_out"
	ScriptOutcomeCompliant    = "compliant"
	ScriptOutcomeWouldFix     = "would_fix"
	ScriptOutcomeFixed        = "fixed"
	ScriptOutcomeFixFailed    = "fix_failed"
	ScriptOutcomeDetectFailed = "detect_failed"
	ScriptOutcomeRefused      = "refused"
	ScriptOutcomeSkipped      = "skipped"
	ScriptOutcomeExpired      = "expired"
)

// Errors.
var (
	ErrScriptNotFound     = errors.New("store: script not found")
	ErrScriptNameTaken    = errors.New("store: a script with this name already exists")
	ErrScriptArchived     = errors.New("store: script is archived")
	ErrScriptRunNotFound  = errors.New("store: script run not found")
	ErrScriptVersionStale = errors.New("store: the script changed while this version was written")
)

// Script is one library entry with its current version.
type Script struct {
	ID             uuid.UUID     `json:"id"`
	Name           string        `json:"name"`
	Description    string        `json:"description"`
	Kind           string        `json:"kind"`
	CurrentVersion int           `json:"current_version"`
	TemplateKey    string        `json:"template_key,omitempty"`
	CreatedBy      *uuid.UUID    `json:"created_by,omitempty"`
	CreatedAt      time.Time     `json:"created_at"`
	UpdatedAt      time.Time     `json:"updated_at"`
	ArchivedAt     *time.Time    `json:"archived_at,omitempty"`
	Current        ScriptVersion `json:"current"`
	LastRunAt      *time.Time    `json:"last_run_at,omitempty"`
}

// ScriptVersion is one immutable version.
type ScriptVersion struct {
	ScriptID       uuid.UUID  `json:"script_id"`
	Version        int        `json:"version"`
	Shell          string     `json:"shell"`
	Tier           string     `json:"tier"`
	Body           string     `json:"body"`
	FixBody        string     `json:"fix_body,omitempty"`
	TimeoutSeconds int        `json:"timeout_seconds"`
	Digest         string     `json:"digest"`
	Note           string     `json:"note,omitempty"`
	CreatedBy      *uuid.UUID `json:"created_by,omitempty"`
	CreatedByEmail string     `json:"created_by_email,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// ScriptSettings are a tenant's script settings.
type ScriptSettings struct {
	AllowUserInstalls   bool       `json:"allow_user_installs"`
	OutputRetentionDays int        `json:"output_retention_days"`
	UpdatedBy           *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt           *time.Time `json:"updated_at,omitempty"`
}

// DefaultScriptOutputRetentionDays applies until a tenant chooses.
const DefaultScriptOutputRetentionDays = 30

// ScriptRun is one run: who ran what, why, and on which devices.
type ScriptRun struct {
	ID              uuid.UUID   `json:"id"`
	ScriptID        uuid.UUID   `json:"script_id"`
	Version         int         `json:"version"`
	ScriptName      string      `json:"script_name"`
	Kind            string      `json:"kind"`
	Shell           string      `json:"shell"`
	Tier            string      `json:"tier"`
	Mode            string      `json:"mode"`
	Reason          string      `json:"reason"`
	TargetDeviceIDs []uuid.UUID `json:"target_device_ids"`
	TargetGroupIDs  []uuid.UUID `json:"target_group_ids"`
	// TargetRings are the rollout rings the run was asked for (0203).
	TargetRings      []int16    `json:"target_rings"`
	RequestedBy      *uuid.UUID `json:"requested_by,omitempty"`
	RequestedByEmail string     `json:"requested_by_email"`
	ApprovedBy       *uuid.UUID `json:"approved_by,omitempty"`
	ApprovedByEmail  string     `json:"approved_by_email,omitempty"`
	ChangeApprovalID *uuid.UUID `json:"change_approval_id,omitempty"`
	Source           string     `json:"source"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	// Counts is the number of targets per outcome.
	Counts map[string]int `json:"counts"`
}

// ScriptRunTarget is one device's part in a run.
type ScriptRunTarget struct {
	RunID          uuid.UUID       `json:"run_id"`
	DeviceID       uuid.UUID       `json:"device_id"`
	Hostname       string          `json:"hostname"`
	CommandID      *uuid.UUID      `json:"command_id,omitempty"`
	Outcome        string          `json:"outcome"`
	DetectExit     *int            `json:"detect_exit,omitempty"`
	ExitCode       *int            `json:"exit_code,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Truncated      bool            `json:"truncated"`
	Error          string          `json:"error,omitempty"`
	DurationMs     *int64          `json:"duration_ms,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
	OutputPurgedAt *time.Time      `json:"output_purged_at,omitempty"`

	// Payload is the signed job to queue for this device; nil for a target
	// that is recorded but not sent (skipped). Write-only.
	Payload json.RawMessage `json:"-"`
}

// ScriptTargetDevice is what a run needs to know about a candidate device.
type ScriptTargetDevice struct {
	ID       uuid.UUID
	Hostname string
	OS       string
	UserMode bool
	Retired  bool
}

const scriptCols = `s.id, s.name, s.description, s.kind, s.current_version, coalesce(s.template_key, ''),
	s.created_by, s.created_at, s.updated_at, s.archived_at,
	v.script_id, v.version, v.shell, v.tier, v.body, coalesce(v.fix_body, ''), v.timeout_seconds, v.digest,
	v.note, v.created_by, v.created_by_email, v.created_at,
	(select max(r.created_at) from script_runs r where r.tenant_id = s.tenant_id and r.script_id = s.id)`

const scriptFrom = `from scripts s
	join script_versions v on v.tenant_id = s.tenant_id and v.script_id = s.id and v.version = s.current_version`

func scanScript(row pgx.Row) (Script, error) {
	var s Script
	v := &s.Current
	err := row.Scan(&s.ID, &s.Name, &s.Description, &s.Kind, &s.CurrentVersion, &s.TemplateKey,
		&s.CreatedBy, &s.CreatedAt, &s.UpdatedAt, &s.ArchivedAt,
		&v.ScriptID, &v.Version, &v.Shell, &v.Tier, &v.Body, &v.FixBody, &v.TimeoutSeconds, &v.Digest,
		&v.Note, &v.CreatedBy, &v.CreatedByEmail, &v.CreatedAt, &s.LastRunAt)
	return s, err
}

func insertScriptVersionTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, v ScriptVersion) error {
	var fix any
	if v.FixBody != "" {
		fix = v.FixBody
	}
	_, err := tx.Exec(ctx, `
		insert into script_versions (tenant_id, script_id, version, shell, tier, body, fix_body,
			timeout_seconds, digest, note, created_by, created_by_email)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		tenantID, v.ScriptID, v.Version, v.Shell, v.Tier, v.Body, fix, v.TimeoutSeconds, v.Digest,
		v.Note, v.CreatedBy, v.CreatedByEmail)
	return err
}

// CreateScript stores a new script with its first version and the audit row,
// in one transaction.
func (db *DB) CreateScript(ctx context.Context, tenantID uuid.UUID, s Script, v ScriptVersion, audit AuditEntry) (Script, error) {
	s.ID = NewID()
	v.ScriptID = s.ID
	v.Version = 1
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var tmpl any
		if s.TemplateKey != "" {
			tmpl = s.TemplateKey
		}
		if _, err := tx.Exec(ctx, `
			insert into scripts (id, tenant_id, name, description, kind, current_version, template_key, created_by)
			values ($1, $2, $3, $4, $5, 1, $6, $7)`,
			s.ID, tenantID, s.Name, s.Description, s.Kind, tmpl, s.CreatedBy); err != nil {
			return err
		}
		if err := insertScriptVersionTx(ctx, tx, tenantID, v); err != nil {
			return err
		}
		audit.TenantID = tenantID
		audit.TargetID = s.ID.String()
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if isUniqueViolation(err) {
		return Script{}, ErrScriptNameTaken
	}
	if err != nil {
		return Script{}, fmt.Errorf("store: create script: %w", err)
	}
	return db.GetScript(ctx, tenantID, s.ID)
}

// AddScriptVersion stores the next version of a script and makes it current.
// base is the version the editor started from: if another version has been
// written since, nothing is stored (ErrScriptVersionStale), so two editors
// cannot silently overwrite each other. name and description, when non-nil,
// replace the script's.
func (db *DB) AddScriptVersion(ctx context.Context, tenantID, scriptID uuid.UUID, base int,
	name, description *string, v ScriptVersion, audit AuditEntry) (Script, error) {

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var (
			current  int
			archived *time.Time
		)
		err := tx.QueryRow(ctx, `select current_version, archived_at from scripts where id = $1 for update`, scriptID).
			Scan(&current, &archived)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrScriptNotFound
		}
		if err != nil {
			return err
		}
		if archived != nil {
			return ErrScriptArchived
		}
		if base != current {
			return ErrScriptVersionStale
		}
		v.ScriptID = scriptID
		v.Version = current + 1
		if err := insertScriptVersionTx(ctx, tx, tenantID, v); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update scripts set current_version = $2, updated_at = now(),
				name = coalesce($3, name), description = coalesce($4, description)
			where id = $1`, scriptID, v.Version, name, description); err != nil {
			return err
		}
		audit.TenantID = tenantID
		audit.TargetID = scriptID.String()
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if isUniqueViolation(err) {
		return Script{}, ErrScriptNameTaken
	}
	if err != nil {
		if errors.Is(err, ErrScriptNotFound) || errors.Is(err, ErrScriptArchived) || errors.Is(err, ErrScriptVersionStale) {
			return Script{}, err
		}
		return Script{}, fmt.Errorf("store: add script version: %w", err)
	}
	return db.GetScript(ctx, tenantID, scriptID)
}

// ArchiveScript takes a script out of the library. Its versions and run
// history stay.
func (db *DB) ArchiveScript(ctx context.Context, tenantID, scriptID uuid.UUID, audit AuditEntry) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update scripts set archived_at = now(), updated_at = now()
			where id = $1 and archived_at is null`, scriptID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrScriptNotFound
		}
		audit.TenantID = tenantID
		audit.TargetID = scriptID.String()
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil && !errors.Is(err, ErrScriptNotFound) {
		return fmt.Errorf("store: archive script: %w", err)
	}
	return err
}

// RestoreScript brings an archived script back into the library, at the
// version it had when it was archived. A live script that has since taken its
// name refuses it (ErrScriptNameTaken); one that is not archived is
// ErrScriptNotFound, the same answer ArchiveScript gives the other way round.
func (db *DB) RestoreScript(ctx context.Context, tenantID, scriptID uuid.UUID, audit AuditEntry) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update scripts set archived_at = null, updated_at = now()
			where id = $1 and archived_at is not null`, scriptID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrScriptNotFound
		}
		audit.TenantID = tenantID
		audit.TargetID = scriptID.String()
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if isUniqueViolation(err) {
		return ErrScriptNameTaken
	}
	if err != nil && !errors.Is(err, ErrScriptNotFound) {
		return fmt.Errorf("store: restore script: %w", err)
	}
	return err
}

// ListScripts returns the library, newest change first. Archived scripts
// only when asked.
func (db *DB) ListScripts(ctx context.Context, tenantID uuid.UUID, archived bool) ([]Script, error) {
	out := []Script{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+scriptCols+` `+scriptFrom+`
			where ($1 or s.archived_at is null)
			order by s.archived_at nulls first, lower(s.name)`, archived)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanScript(rows)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list scripts: %w", err)
	}
	return out, nil
}

// GetScript reads one script with its current version.
func (db *DB) GetScript(ctx context.Context, tenantID, scriptID uuid.UUID) (Script, error) {
	var s Script
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		s, err = scanScript(tx.QueryRow(ctx, `select `+scriptCols+` `+scriptFrom+` where s.id = $1`, scriptID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Script{}, ErrScriptNotFound
	}
	if err != nil {
		return Script{}, fmt.Errorf("store: get script: %w", err)
	}
	return s, nil
}

// ScriptByTemplateKey finds the live script added from a template key --
// how another server feature finds the library entry it registered.
func (db *DB) ScriptByTemplateKey(ctx context.Context, tenantID uuid.UUID, key string) (Script, error) {
	var s Script
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		s, err = scanScript(tx.QueryRow(ctx, `select `+scriptCols+` `+scriptFrom+`
			where s.template_key = $1 and s.archived_at is null
			order by s.created_at limit 1`, key))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Script{}, ErrScriptNotFound
	}
	if err != nil {
		return Script{}, fmt.Errorf("store: script by template key: %w", err)
	}
	return s, nil
}

// GetScriptVersion reads one version of a script.
func (db *DB) GetScriptVersion(ctx context.Context, tenantID, scriptID uuid.UUID, version int) (ScriptVersion, error) {
	var v ScriptVersion
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select script_id, version, shell, tier, body, coalesce(fix_body, ''), timeout_seconds, digest,
			       note, created_by, created_by_email, created_at
			from script_versions where script_id = $1 and version = $2`, scriptID, version).
			Scan(&v.ScriptID, &v.Version, &v.Shell, &v.Tier, &v.Body, &v.FixBody,
				&v.TimeoutSeconds, &v.Digest, &v.Note, &v.CreatedBy, &v.CreatedByEmail, &v.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ScriptVersion{}, ErrScriptNotFound
	}
	if err != nil {
		return ScriptVersion{}, fmt.Errorf("store: get script version: %w", err)
	}
	return v, nil
}

// ScriptVersions lists every version of a script, newest first.
func (db *DB) ScriptVersions(ctx context.Context, tenantID, scriptID uuid.UUID) ([]ScriptVersion, error) {
	out := []ScriptVersion{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select script_id, version, shell, tier, body, coalesce(fix_body, ''), timeout_seconds, digest,
			       note, created_by, created_by_email, created_at
			from script_versions where script_id = $1 order by version desc`, scriptID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v ScriptVersion
			if err := rows.Scan(&v.ScriptID, &v.Version, &v.Shell, &v.Tier, &v.Body, &v.FixBody,
				&v.TimeoutSeconds, &v.Digest, &v.Note, &v.CreatedBy, &v.CreatedByEmail, &v.CreatedAt); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: script versions: %w", err)
	}
	return out, nil
}

// GetScriptSettings reads a tenant's settings; defaults when never set.
func (db *DB) GetScriptSettings(ctx context.Context, tenantID uuid.UUID) (ScriptSettings, error) {
	out := ScriptSettings{OutputRetentionDays: DefaultScriptOutputRetentionDays}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select allow_user_installs, output_retention_days, updated_by, updated_at
			from script_settings`).Scan(&out.AllowUserInstalls, &out.OutputRetentionDays, &out.UpdatedBy, &out.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return ScriptSettings{}, fmt.Errorf("store: script settings: %w", err)
	}
	return out, nil
}

// SetScriptSettings upserts a tenant's settings and writes the audit row in
// the same transaction.
func (db *DB) SetScriptSettings(ctx context.Context, tenantID uuid.UUID, s ScriptSettings, by uuid.UUID, audit AuditEntry) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into script_settings (tenant_id, allow_user_installs, output_retention_days, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id) do update set allow_user_installs = excluded.allow_user_installs,
				output_retention_days = excluded.output_retention_days,
				updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, s.AllowUserInstalls, s.OutputRetentionDays, by); err != nil {
			return err
		}
		audit.TenantID = tenantID
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set script settings: %w", err)
	}
	return nil
}

// ScriptTargetDevices resolves explicit device ids and device groups to the
// tenant's devices, each once. Ids that are not this tenant's devices or
// groups resolve to nothing.
func (db *DB) ScriptTargetDevices(ctx context.Context, tenantID uuid.UUID, deviceIDs, groupIDs []uuid.UUID) ([]ScriptTargetDevice, error) {
	out := []ScriptTargetDevice{}
	if deviceIDs == nil {
		deviceIDs = []uuid.UUID{}
	}
	if groupIDs == nil {
		groupIDs = []uuid.UUID{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, hostname, os, health_user_mode, retired_at is not null
			from devices
			where id = any($1) or device_group_id = any($2)
			order by hostname, id`, deviceIDs, groupIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d ScriptTargetDevice
			if err := rows.Scan(&d.ID, &d.Hostname, &d.OS, &d.UserMode, &d.Retired); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: script target devices: %w", err)
	}
	return out, nil
}

// CreateScriptRun stores a run, queues a command for every target that
// carries a payload, records every target, and writes the audit row -- in one
// transaction, so a run either went to all its devices or to none.
func (db *DB) CreateScriptRun(ctx context.Context, tenantID uuid.UUID, run ScriptRun, targets []ScriptRunTarget,
	commandKind string, audit AuditEntry) (ScriptRun, error) {

	if run.TargetDeviceIDs == nil {
		run.TargetDeviceIDs = []uuid.UUID{}
	}
	if run.TargetGroupIDs == nil {
		run.TargetGroupIDs = []uuid.UUID{}
	}
	if run.TargetRings == nil {
		run.TargetRings = []int16{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into script_runs (id, tenant_id, script_id, version, script_name, kind, shell, tier, mode, reason,
				target_device_ids, target_group_ids, requested_by, requested_by_email, approved_by,
				approved_by_email, change_approval_id, source, expires_at, target_rings)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
			run.ID, tenantID, run.ScriptID, run.Version, run.ScriptName, run.Kind, run.Shell, run.Tier, run.Mode,
			run.Reason, run.TargetDeviceIDs, run.TargetGroupIDs, run.RequestedBy, run.RequestedByEmail,
			run.ApprovedBy, run.ApprovedByEmail, run.ChangeApprovalID, run.Source, run.ExpiresAt, run.TargetRings); err != nil {
			return err
		}
		for i := range targets {
			t := &targets[i]
			if t.Payload != nil {
				id := NewID()
				if _, err := tx.Exec(ctx, `
					insert into device_commands (id, tenant_id, device_id, kind, payload, created_by)
					values ($1, $2, $3, $4, $5, $6)`,
					id, tenantID, t.DeviceID, commandKind, []byte(t.Payload), run.RequestedBy); err != nil {
					return err
				}
				t.CommandID = &id
			}
			var errArg any
			if t.Error != "" {
				errArg = t.Error
			}
			var finished any
			if t.Outcome != ScriptOutcomeQueued {
				finished = time.Now().UTC()
			}
			if _, err := tx.Exec(ctx, `
				insert into script_run_targets (tenant_id, run_id, device_id, hostname, command_id, outcome, error, finished_at)
				values ($1, $2, $3, $4, $5, $6, $7, $8)`,
				tenantID, run.ID, t.DeviceID, t.Hostname, t.CommandID, t.Outcome, errArg, finished); err != nil {
				return err
			}
		}
		audit.TenantID = tenantID
		audit.TargetID = run.ID.String()
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	if err != nil {
		return ScriptRun{}, fmt.Errorf("store: create script run: %w", err)
	}
	return db.GetScriptRun(ctx, tenantID, run.ID)
}

// ScriptTargetResult is what a device's answer settles for its target.
type ScriptTargetResult struct {
	Outcome    string
	DetectExit *int
	ExitCode   *int
	Result     json.RawMessage
	Truncated  bool
	Error      string
	DurationMs *int64
}

// SettleScriptTarget settles the target a command carried, if it is a script
// command still waiting for its answer: settle is called only then, with the
// run's mode, to work out the result. The command row's copy of the output is
// cleared so the target row is the only one. Scoped to (tenant, device,
// command), the same scope CompleteCommand gives the answer. Returns the run
// id, or uuid.Nil when the command was not a waiting script target.
func (db *DB) SettleScriptTarget(ctx context.Context, tenantID, deviceID, commandID uuid.UUID,
	settle func(mode string) ScriptTargetResult) (uuid.UUID, error) {

	var runID uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var mode string
		err := tx.QueryRow(ctx, `
			select t.run_id, r.mode from script_run_targets t
			join script_runs r on r.tenant_id = t.tenant_id and r.id = t.run_id
			where t.tenant_id = $1 and t.device_id = $2 and t.command_id = $3 and t.outcome = 'queued'
			for update of t`, tenantID, deviceID, commandID).Scan(&runID, &mode)
		if errors.Is(err, pgx.ErrNoRows) {
			runID = uuid.Nil
			return nil
		}
		if err != nil {
			return err
		}
		r := settle(mode)
		var result any
		if len(r.Result) > 0 {
			result = []byte(r.Result)
		}
		var errArg any
		if r.Error != "" {
			errArg = r.Error
		}
		if _, err := tx.Exec(ctx, `
			update script_run_targets
			set outcome = $4, detect_exit = $5, exit_code = $6, result = $7, truncated = $8,
			    error = $9, duration_ms = $10, finished_at = now()
			where tenant_id = $1 and device_id = $2 and command_id = $3`,
			tenantID, deviceID, commandID, r.Outcome, r.DetectExit, r.ExitCode, result, r.Truncated,
			errArg, r.DurationMs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update device_commands set result = null
			where tenant_id = $1 and device_id = $2 and id = $3`, tenantID, deviceID, commandID); err != nil {
			return err
		}
		// The result is on the record with the run it answers. Never the
		// output: the audit log is kept for good, the output only for the
		// workspace's retention. No actor: the device answered, not a person.
		detail, _ := json.Marshal(map[string]any{
			"run_id": runID.String(), "device_id": deviceID.String(), "command_id": commandID.String(),
			"outcome": r.Outcome, "detect_exit": r.DetectExit, "exit_code": r.ExitCode,
			"duration_ms": r.DurationMs, "truncated": r.Truncated, "error": r.Error,
		})
		_, err = db.AppendAuditTx(ctx, tx, AuditEntry{
			TenantID: tenantID, Action: "script.result", TargetType: "script_run",
			TargetID: runID.String(), Detail: detail,
		})
		return err
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("store: settle script target: %w", err)
	}
	return runID, nil
}

// ScriptRunFilter narrows ListScriptRuns.
type ScriptRunFilter struct {
	ScriptID *uuid.UUID
	DeviceID *uuid.UUID
	Limit    int
}

const scriptRunCols = `r.id, r.script_id, r.version, r.script_name, r.kind, r.shell, r.tier, r.mode, r.reason,
	r.target_device_ids, r.target_group_ids, r.requested_by, r.requested_by_email, r.approved_by,
	r.approved_by_email, r.change_approval_id, r.source, r.created_at, r.expires_at, r.target_rings,
	coalesce((select jsonb_object_agg(outcome, n) from (
		select outcome, count(*) as n from script_run_targets t
		where t.tenant_id = r.tenant_id and t.run_id = r.id group by outcome) c), '{}'::jsonb)`

func scanScriptRun(row pgx.Row) (ScriptRun, error) {
	var (
		r      ScriptRun
		counts []byte
	)
	if err := row.Scan(&r.ID, &r.ScriptID, &r.Version, &r.ScriptName, &r.Kind, &r.Shell, &r.Tier, &r.Mode,
		&r.Reason, &r.TargetDeviceIDs, &r.TargetGroupIDs, &r.RequestedBy, &r.RequestedByEmail,
		&r.ApprovedBy, &r.ApprovedByEmail, &r.ChangeApprovalID, &r.Source, &r.CreatedAt, &r.ExpiresAt,
		&r.TargetRings, &counts); err != nil {
		return ScriptRun{}, err
	}
	r.Counts = map[string]int{}
	if err := json.Unmarshal(counts, &r.Counts); err != nil {
		return ScriptRun{}, err
	}
	return r, nil
}

// ListScriptRuns returns runs, newest first.
func (db *DB) ListScriptRuns(ctx context.Context, tenantID uuid.UUID, f ScriptRunFilter) ([]ScriptRun, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	out := []ScriptRun{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+scriptRunCols+` from script_runs r
			where ($1::uuid is null or r.script_id = $1)
			  and ($2::uuid is null or exists (select 1 from script_run_targets t
			       where t.tenant_id = r.tenant_id and t.run_id = r.id and t.device_id = $2))
			order by r.created_at desc limit $3`, f.ScriptID, f.DeviceID, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanScriptRun(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list script runs: %w", err)
	}
	return out, nil
}

// GetScriptRun reads one run.
func (db *DB) GetScriptRun(ctx context.Context, tenantID, runID uuid.UUID) (ScriptRun, error) {
	var r ScriptRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanScriptRun(tx.QueryRow(ctx, `select `+scriptRunCols+` from script_runs r where r.id = $1`, runID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ScriptRun{}, ErrScriptRunNotFound
	}
	if err != nil {
		return ScriptRun{}, fmt.Errorf("store: get script run: %w", err)
	}
	return r, nil
}

// ScriptRunTargets lists a run's targets, output included unless purged. A
// non-nil device narrows it to that device.
func (db *DB) ScriptRunTargets(ctx context.Context, tenantID, runID uuid.UUID, device *uuid.UUID) ([]ScriptRunTarget, error) {
	out := []ScriptRunTarget{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select run_id, device_id, hostname, command_id, outcome, detect_exit, exit_code, result, truncated,
			       coalesce(error, ''), duration_ms, created_at, finished_at, output_purged_at
			from script_run_targets
			where run_id = $1 and ($2::uuid is null or device_id = $2)
			order by hostname, device_id`, runID, device)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t ScriptRunTarget
			var result []byte
			if err := rows.Scan(&t.RunID, &t.DeviceID, &t.Hostname, &t.CommandID, &t.Outcome, &t.DetectExit,
				&t.ExitCode, &result, &t.Truncated, &t.Error, &t.DurationMs, &t.CreatedAt, &t.FinishedAt,
				&t.OutputPurgedAt); err != nil {
				return err
			}
			if len(result) > 0 {
				t.Result = json.RawMessage(result)
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: script run targets: %w", err)
	}
	return out, nil
}

// ExpireScriptTargets settles every target still waiting on a job that has
// expired, across every tenant, and completes its command so the device is
// never handed it. Returns how many were expired.
func (db *DB) ExpireScriptTargets(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update script_run_targets t
			set outcome = 'expired', finished_at = $1,
			    error = 'The device did not answer before the job expired.'
			from script_runs r
			where r.tenant_id = t.tenant_id and r.id = t.run_id
			  and t.outcome = 'queued' and r.expires_at < $1
			returning t.tenant_id, t.command_id`, now)
		if err != nil {
			return err
		}
		type cmd struct{ tenant, id uuid.UUID }
		var cmds []cmd
		for rows.Next() {
			var c cmd
			var id *uuid.UUID
			if err := rows.Scan(&c.tenant, &id); err != nil {
				rows.Close()
				return err
			}
			if id != nil {
				c.id = *id
				cmds = append(cmds, c)
			}
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range cmds {
			if _, err := tx.Exec(ctx, `
				update device_commands set completed_at = $3, error = 'expired'
				where tenant_id = $1 and id = $2 and completed_at is null`, c.tenant, c.id, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: expire script targets: %w", err)
	}
	return n, nil
}

// PurgeScriptOutput clears the output of every target finished longer ago
// than its tenant's output retention, across every tenant. The outcome and
// exit codes stay; the output does not. Returns how many were cleared.
func (db *DB) PurgeScriptOutput(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update script_run_targets t
			set result = null, output_purged_at = $1
			where t.result is not null
			  and t.finished_at < $1::timestamptz - make_interval(days => coalesce(
			      (select s.output_retention_days from script_settings s where s.tenant_id = t.tenant_id), $2))`,
			now, DefaultScriptOutputRetentionDays)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge script output: %w", err)
	}
	return n, nil
}
