package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The classification lifecycle (0491, PRD 1.4): rules that label by writer,
// the workspace's settings, each file's current label and its history.

// ChangeActionLabelDowngrade is lowering a file's label by hand (0491): a
// workspace can put it behind a second person.
const ChangeActionLabelDowngrade = "label.downgrade"

// ErrClassificationRuleNotFound is returned for an id not in the tenant.
var ErrClassificationRuleNotFound = errors.New("store: classification rule not found")

// ErrFileLabelNotFound is returned for a label id not in the tenant.
var ErrFileLabelNotFound = errors.New("store: file label not found")

// ErrClassificationRuleNameTaken is returned for a duplicate name.
var ErrClassificationRuleNameTaken = errors.New("store: a classification rule with that name exists")

// ClassificationRule is one classification_rules row.
type ClassificationRule struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Label     string    `json:"label"`
	Users     []string  `json:"users"`
	Groups    []string  `json:"groups"`
	Processes []string  `json:"processes"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Policy is the bundle form, groups not yet expanded.
func (r ClassificationRule) Policy() policy.ClassificationRule {
	return policy.ClassificationRule{ID: r.ID.String(), Name: r.Name, Label: r.Label,
		Users: r.Users, Groups: r.Groups, Processes: r.Processes}
}

const classificationRuleCols = `id, name, label, users, groups, processes, enabled, created_at, updated_at`

func scanClassificationRule(row pgx.Row) (ClassificationRule, error) {
	var r ClassificationRule
	err := row.Scan(&r.ID, &r.Name, &r.Label, &r.Users, &r.Groups, &r.Processes, &r.Enabled, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListClassificationRules lists the tenant's rules by name.
func (db *DB) ListClassificationRules(ctx context.Context, tenantID uuid.UUID) ([]ClassificationRule, error) {
	out := []ClassificationRule{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+classificationRuleCols+` from classification_rules order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanClassificationRule(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: classification rules: %w", err)
	}
	return out, nil
}

// SaveClassificationRule creates (zero ID) or replaces a rule.
func (db *DB) SaveClassificationRule(ctx context.Context, tenantID uuid.UUID, r ClassificationRule, by uuid.UUID) (ClassificationRule, error) {
	var out ClassificationRule
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if r.ID == uuid.Nil {
			out, err = scanClassificationRule(tx.QueryRow(ctx, `
				insert into classification_rules (tenant_id, name, label, users, groups, processes, enabled, created_by)
				values ($1, $2, $3, $4, $5, $6, $7, $8)
				returning `+classificationRuleCols,
				tenantID, r.Name, r.Label, orEmpty(r.Users), orEmpty(r.Groups), orEmpty(r.Processes), r.Enabled, by))
		} else {
			out, err = scanClassificationRule(tx.QueryRow(ctx, `
				update classification_rules set name = $2, label = $3, users = $4, groups = $5, processes = $6,
				       enabled = $7, updated_at = now()
				where id = $1
				returning `+classificationRuleCols,
				r.ID, r.Name, r.Label, orEmpty(r.Users), orEmpty(r.Groups), orEmpty(r.Processes), r.Enabled))
		}
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ClassificationRule{}, ErrClassificationRuleNotFound
	case isUniqueViolation(err):
		return ClassificationRule{}, ErrClassificationRuleNameTaken
	case err != nil:
		return ClassificationRule{}, fmt.Errorf("store: save classification rule: %w", err)
	}
	return out, nil
}

// DeleteClassificationRule removes a rule.
func (db *DB) DeleteClassificationRule(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from classification_rules where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrClassificationRuleNotFound
		}
		return nil
	})
}

// ClassificationSettings is the workspace's classification_settings row.
type ClassificationSettings struct {
	LabelInheritance bool       `json:"label_inheritance"`
	ReviewDays       *int       `json:"review_days"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
}

// ClassificationSettings reads the settings; absent is off and no review.
func (db *DB) ClassificationSettings(ctx context.Context, tenantID uuid.UUID) (ClassificationSettings, error) {
	var s ClassificationSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `select label_inheritance, review_days, updated_at from classification_settings`).
			Scan(&s.LabelInheritance, &s.ReviewDays, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			s.UpdatedAt = &at
		}
		return err
	})
	if err != nil {
		return ClassificationSettings{}, fmt.Errorf("store: classification settings: %w", err)
	}
	return s, nil
}

// SetClassificationSettings replaces the settings.
func (db *DB) SetClassificationSettings(ctx context.Context, tenantID uuid.UUID, s ClassificationSettings, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into classification_settings (tenant_id, label_inheritance, review_days, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id) do update set label_inheritance = excluded.label_inheritance,
			    review_days = excluded.review_days, updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, s.LabelInheritance, s.ReviewDays, by)
		return err
	})
}

// FileLabel is one file_labels row.
type FileLabel struct {
	ID            uuid.UUID  `json:"id"`
	DeviceID      uuid.UUID  `json:"device_id"`
	Hostname      string     `json:"hostname,omitempty"`
	Path          string     `json:"path"`
	SHA256        string     `json:"sha256,omitempty"`
	Label         string     `json:"label"`
	Source        string     `json:"source"`
	RuleID        string     `json:"rule_id,omitempty"`
	InheritedFrom string     `json:"inherited_from,omitempty"`
	SetByEmail    string     `json:"set_by_email,omitempty"`
	Justification string     `json:"justification,omitempty"`
	ReviewDueAt   *time.Time `json:"review_due_at,omitempty"`
	ReviewedAt    *time.Time `json:"reviewed_at,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
	// Expired is review_due_at in the past: the label is due for
	// reassessment.
	Expired bool `json:"expired"`
}

const fileLabelCols = `f.id, f.device_id, coalesce(d.hostname, ''), f.path, coalesce(f.sha256, ''), f.label, f.source,
	coalesce(f.rule_id, ''), coalesce(f.inherited_from, ''), coalesce(f.set_by_email, ''),
	coalesce(f.justification, ''), f.review_due_at, f.reviewed_at, f.updated_at,
	coalesce(f.review_due_at < now(), false)`

func scanFileLabel(row pgx.Row) (FileLabel, error) {
	var f FileLabel
	err := row.Scan(&f.ID, &f.DeviceID, &f.Hostname, &f.Path, &f.SHA256, &f.Label, &f.Source, &f.RuleID,
		&f.InheritedFrom, &f.SetByEmail, &f.Justification, &f.ReviewDueAt, &f.ReviewedAt, &f.UpdatedAt, &f.Expired)
	return f, err
}

// FileLabelAt is the current label of one file, ok false when none is known.
func (db *DB) FileLabelAt(ctx context.Context, tenantID, deviceID uuid.UUID, path string) (FileLabel, bool, error) {
	var (
		f  FileLabel
		ok bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		f, err = scanFileLabel(tx.QueryRow(ctx, `select `+fileLabelCols+`
			from file_labels f left join devices d on d.id = f.device_id
			where f.device_id = $1 and f.path = $2`, deviceID, path))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	if err != nil {
		return FileLabel{}, false, fmt.Errorf("store: file label: %w", err)
	}
	return f, ok, nil
}

// LabelReviews lists labels with a review date, the overdue first, at most
// limit.
func (db *DB) LabelReviews(ctx context.Context, tenantID uuid.UUID, onlyExpired bool, limit int) ([]FileLabel, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out := []FileLabel{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+fileLabelCols+`
			from file_labels f left join devices d on d.id = f.device_id
			where f.review_due_at is not null and ($1 = false or f.review_due_at < now())
			order by f.review_due_at limit $2`, onlyExpired, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFileLabel(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: label reviews: %w", err)
	}
	return out, nil
}

// LabelChange is one label_history row.
type LabelChange struct {
	ID               uuid.UUID  `json:"id"`
	DeviceID         uuid.UUID  `json:"device_id"`
	Hostname         string     `json:"hostname,omitempty"`
	Path             string     `json:"path"`
	SHA256           string     `json:"sha256,omitempty"`
	FromLabel        string     `json:"from_label,omitempty"`
	ToLabel          string     `json:"to_label"`
	Source           string     `json:"source"`
	RuleID           string     `json:"rule_id,omitempty"`
	InheritedFrom    string     `json:"inherited_from,omitempty"`
	EventID          *uuid.UUID `json:"event_id,omitempty"`
	Actor            string     `json:"actor"`
	Justification    string     `json:"justification,omitempty"`
	ChangeApprovalID *uuid.UUID `json:"change_approval_id,omitempty"`
	OccurredAt       time.Time  `json:"occurred_at"`
}

// LabelHistoryFilter narrows the history: by device and path, or by content
// hash (every copy of the same bytes), newest first.
type LabelHistoryFilter struct {
	DeviceID *uuid.UUID
	Path     string
	SHA256   string
	Limit    int
}

// LabelHistory lists label changes.
func (db *DB) LabelHistory(ctx context.Context, tenantID uuid.UUID, f LabelHistoryFilter) ([]LabelChange, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 200
	}
	out := []LabelChange{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select h.id, h.device_id, coalesce(d.hostname, ''), h.path, coalesce(h.sha256, ''),
			       coalesce(h.from_label, ''), h.to_label, h.source, coalesce(h.rule_id, ''),
			       coalesce(h.inherited_from, ''), h.event_id, h.actor, coalesce(h.justification, ''),
			       h.change_approval_id, h.occurred_at
			from label_history h left join devices d on d.id = h.device_id
			where ($1::uuid is null or h.device_id = $1)
			  and ($2 = '' or h.path = $2)
			  and ($3 = '' or h.sha256 = $3)
			order by h.occurred_at desc, h.recorded_at desc
			limit $4`, f.DeviceID, f.Path, f.SHA256, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c LabelChange
			if err := rows.Scan(&c.ID, &c.DeviceID, &c.Hostname, &c.Path, &c.SHA256, &c.FromLabel, &c.ToLabel,
				&c.Source, &c.RuleID, &c.InheritedFrom, &c.EventID, &c.Actor, &c.Justification,
				&c.ChangeApprovalID, &c.OccurredAt); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: label history: %w", err)
	}
	return out, nil
}

// EventLabel is what an ingested event says about a file's label.
type EventLabel struct {
	EventUUID     uuid.UUID
	DeviceID      uuid.UUID
	Path          string
	SHA256        string
	Label         string
	Source        string
	RuleID        string
	InheritedFrom string
	OccurredAt    time.Time
}

// RecordEventLabelTx keeps file_labels current from an event and appends a
// history row when the label changed. An event older than the label on
// record -- a spooled one arriving late -- changes nothing, so a stale
// observation cannot roll a label back. A label set by hand is not replaced
// by an event that agrees with it, and is replaced (with history) by one that
// does not: the endpoint is where the file is.
func RecordEventLabelTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, e EventLabel) error {
	if e.Path == "" || e.Label == "" {
		return nil
	}
	source := e.Source
	if source == "" {
		source = policy.LabelSourceContent
	}
	var (
		prevLabel string
		prevAt    time.Time
		found     bool
	)
	err := tx.QueryRow(ctx, `select label, updated_at from file_labels where device_id = $1 and path = $2 for update`,
		e.DeviceID, e.Path).Scan(&prevLabel, &prevAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return fmt.Errorf("file label: %w", err)
	default:
		found = true
	}
	if !found && source == policy.LabelSourceContent && (e.Label == "PUBLIC" || e.Label == "INTERNAL") {
		// The everyday default for every file the agent glances at: not
		// worth a row until the file is ever labelled something else.
		return nil
	}
	if found && e.OccurredAt.Before(prevAt) {
		return nil
	}
	if found && prevLabel == e.Label {
		// Same label: only a new content hash is worth a write.
		_, err := tx.Exec(ctx, `update file_labels set sha256 = $3
			where device_id = $1 and path = $2 and $3 <> '' and sha256 is distinct from $3`,
			e.DeviceID, e.Path, e.SHA256)
		return err
	}
	if _, err := tx.Exec(ctx, `
		insert into file_labels (tenant_id, device_id, path, sha256, label, source, rule_id, inherited_from, updated_at)
		values ($1, $2, $3, nullif($4, ''), $5, $6, nullif($7, ''), nullif($8, ''), $9)
		on conflict (tenant_id, device_id, path) do update set
		    sha256 = excluded.sha256, label = excluded.label, source = excluded.source,
		    rule_id = excluded.rule_id, inherited_from = excluded.inherited_from,
		    set_by = null, set_by_email = null, justification = null, updated_at = excluded.updated_at`,
		tenantID, e.DeviceID, e.Path, e.SHA256, e.Label, source, e.RuleID, e.InheritedFrom, e.OccurredAt); err != nil {
		return fmt.Errorf("file label: %w", err)
	}
	var from *string
	if found {
		from = &prevLabel
	}
	_, err = tx.Exec(ctx, `
		insert into label_history (tenant_id, device_id, path, sha256, from_label, to_label, source, rule_id,
		    inherited_from, event_id, actor, occurred_at)
		values ($1, $2, $3, nullif($4, ''), $5, $6, $7, nullif($8, ''), nullif($9, ''), $10, 'agent', $11)`,
		tenantID, e.DeviceID, e.Path, e.SHA256, from, e.Label, source, e.RuleID, e.InheritedFrom,
		e.EventUUID, e.OccurredAt)
	if err != nil {
		return fmt.Errorf("label history: %w", err)
	}
	return nil
}

// ManualLabel is a label set by a person in the console.
type ManualLabel struct {
	DeviceID         uuid.UUID
	Path             string
	FromLabel        string
	Label            string // "" clears the floor
	Justification    string
	ReviewDueAt      *time.Time
	ActorID          uuid.UUID
	ActorEmail       string
	ChangeApprovalID *uuid.UUID
}

// RecordManualLabel stores a label set by hand and its history row.
func (db *DB) RecordManualLabel(ctx context.Context, tenantID uuid.UUID, m ManualLabel, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into file_labels (tenant_id, device_id, path, label, source, set_by, set_by_email,
			    justification, review_due_at, updated_at)
			values ($1, $2, $3, $4, 'manual', $5, $6, nullif($7, ''), $8, $9)
			on conflict (tenant_id, device_id, path) do update set
			    label = excluded.label, source = 'manual', rule_id = null, inherited_from = null,
			    set_by = excluded.set_by, set_by_email = excluded.set_by_email,
			    justification = excluded.justification, review_due_at = excluded.review_due_at,
			    reviewed_at = null, updated_at = excluded.updated_at`,
			tenantID, m.DeviceID, m.Path, m.Label, m.ActorID, m.ActorEmail, m.Justification, m.ReviewDueAt, now); err != nil {
			return fmt.Errorf("store: manual label: %w", err)
		}
		var from *string
		if m.FromLabel != "" {
			from = &m.FromLabel
		}
		_, err := tx.Exec(ctx, `
			insert into label_history (tenant_id, device_id, path, from_label, to_label, source, actor_id, actor,
			    justification, change_approval_id, occurred_at)
			values ($1, $2, $3, $4, $5, 'manual', $6, $7, nullif($8, ''), $9, $10)`,
			tenantID, m.DeviceID, m.Path, from, m.Label, m.ActorID, m.ActorEmail, m.Justification,
			m.ChangeApprovalID, now)
		if err != nil {
			return fmt.Errorf("store: label history: %w", err)
		}
		return nil
	})
}

// ReviewFileLabel records that a person reassessed a label and kept it, with
// the next review date.
func (db *DB) ReviewFileLabel(ctx context.Context, tenantID, id uuid.UUID, next *time.Time,
	actorID uuid.UUID, actorEmail, note string, now time.Time) (FileLabel, error) {
	var out FileLabel
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update file_labels set review_due_at = $2, reviewed_at = $3 where id = $1`,
			id, next, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		out, err = scanFileLabel(tx.QueryRow(ctx, `select `+fileLabelCols+`
			from file_labels f left join devices d on d.id = f.device_id where f.id = $1`, id))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			insert into label_history (tenant_id, device_id, path, sha256, from_label, to_label, source,
			    actor_id, actor, justification, occurred_at)
			values ($1, $2, $3, nullif($4, ''), $5, $5, 'review', $6, $7, nullif($8, ''), $9)`,
			tenantID, out.DeviceID, out.Path, out.SHA256, out.Label, actorID, actorEmail, note, now)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return FileLabel{}, ErrFileLabelNotFound
	}
	if err != nil {
		return FileLabel{}, fmt.Errorf("store: review label: %w", err)
	}
	return out, nil
}

// SetEventContextTx stores an event's policy context and label source
// (0490) on the row just inserted.
func SetEventContextTx(ctx context.Context, tx pgx.Tx, eventUUID uuid.UUID, occurredAt time.Time,
	policyContext []byte, labelSource string) error {
	if len(policyContext) == 0 && labelSource == "" {
		return nil
	}
	var pc any
	if len(policyContext) > 0 {
		pc = string(policyContext)
	}
	_, err := tx.Exec(ctx, `update events set policy_context = $3::jsonb, label_source = nullif($4, '')
		where id = $1 and occurred_at = $2`, eventUUID, occurredAt, pc, labelSource)
	if err != nil {
		return fmt.Errorf("event context: %w", err)
	}
	return nil
}

// afterEventInsert stores what an event says about its policy context and its
// file's label, in the ingest transaction (IngestEvent).
func afterEventInsert(ctx context.Context, tx pgx.Tx, tenantID, eventUUID uuid.UUID, ev IncomingEvent) error {
	if err := SetEventContextTx(ctx, tx, eventUUID, ev.OccurredAt, ev.PolicyContext, ev.LabelSource); err != nil {
		return err
	}
	return RecordEventLabelTx(ctx, tx, tenantID, EventLabel{
		EventUUID: eventUUID, DeviceID: ev.DeviceID, Path: ev.ObjectPath, SHA256: ev.ObjectSHA256,
		Label: ev.Label, Source: ev.LabelSource, RuleID: ev.LabelRuleID, InheritedFrom: ev.LabelInheritedFrom,
		OccurredAt: ev.OccurredAt,
	})
}
