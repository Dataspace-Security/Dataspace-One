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

// Saved reports, their schedules, produced files and share links (PRD 19,
// migrations 0526-0529). The report engine itself is internal/server/reports;
// this file only keeps its records.
//
// Visibility is enforced here, in the WHERE clause of every read, not by the
// caller filtering a list: a private report someone else owns is simply not
// found, so no handler can forget the check and leak one.

var (
	ErrSavedReportNotFound         = errors.New("store: saved report not found")
	ErrSavedReportScheduleNotFound = errors.New("store: saved report schedule not found")
	ErrSavedReportRunNotFound      = errors.New("store: saved report file not found")
	ErrSavedReportLinkExpired      = errors.New("store: saved report link expired")
	ErrSavedReportLinkRevoked      = errors.New("store: saved report link revoked")
)

// SavedReport is one saved report. Spec is the reports package's spec,
// stored as JSON; the store does not interpret it.
type SavedReport struct {
	ID          uuid.UUID       `json:"id"`
	TenantID    uuid.UUID       `json:"-"`
	OwnerID     uuid.UUID       `json:"owner_id"`
	OwnerEmail  string          `json:"owner_email"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	BuiltinID   string          `json:"builtin_id,omitempty"`
	Spec        json.RawMessage `json:"spec"`
	Visibility  string          `json:"visibility"`
	Roles       []string        `json:"roles"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// ReportViewer is who is asking: the visibility rules need the person and
// their built-in role; their custom roles are read in the same statement.
type ReportViewer struct {
	UserID uuid.UUID
	Role   string
}

// savedReportVisible is the visibility rule as SQL, over alias r, with the
// viewer's user id in $2 and built-in role in $3. Custom roles count whether
// assigned directly or carried by a SCIM group, the same two sources
// UserCustomPermissions reads.
const savedReportVisible = `(r.owner_id = $2
	or r.visibility = 'workspace'
	or (r.visibility = 'roles' and (
		$3::text = any (r.roles)
		or exists (select 1 from rbac_role_assignments a
		           where a.tenant_id = r.tenant_id and a.user_id = $2 and a.role_name = any (r.roles))
		or exists (select 1 from scim_group_members m
		           join scim_groups g on g.tenant_id = m.tenant_id and g.id = m.group_id
		           where m.tenant_id = r.tenant_id and m.user_id = $2
		             and g.removed_at is null and g.rbac_role = any (r.roles)))))`

const savedReportColumns = `r.id, r.tenant_id, r.owner_id, coalesce(u.email, ''), r.name, r.description,
	r.kind, r.builtin_id, r.spec, r.visibility, r.roles, r.created_at, r.updated_at`

const savedReportFrom = `from saved_reports r left join users u on u.tenant_id = r.tenant_id and u.id = r.owner_id`

func scanSavedReport(row pgx.Row) (SavedReport, error) {
	var r SavedReport
	err := row.Scan(&r.ID, &r.TenantID, &r.OwnerID, &r.OwnerEmail, &r.Name, &r.Description,
		&r.Kind, &r.BuiltinID, &r.Spec, &r.Visibility, &r.Roles, &r.CreatedAt, &r.UpdatedAt)
	if r.Roles == nil {
		r.Roles = []string{}
	}
	return r, err
}

// CreateSavedReport stores a new report owned by r.OwnerID.
func (db *DB) CreateSavedReport(ctx context.Context, r SavedReport) (SavedReport, error) {
	r.ID = NewID()
	if r.Roles == nil {
		r.Roles = []string{}
	}
	if len(r.Spec) == 0 {
		r.Spec = json.RawMessage(`{}`)
	}
	var out SavedReport
	err := db.InTenant(ctx, r.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into saved_reports (id, tenant_id, owner_id, name, description, kind, builtin_id, spec, visibility, roles)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			r.ID, r.TenantID, r.OwnerID, r.Name, r.Description, r.Kind, r.BuiltinID, r.Spec, r.Visibility, r.Roles); err != nil {
			return err
		}
		var err error
		out, err = scanSavedReport(tx.QueryRow(ctx, `select `+savedReportColumns+` `+savedReportFrom+` where r.id = $1`, r.ID))
		return err
	})
	if err != nil {
		return SavedReport{}, fmt.Errorf("store: create saved report: %w", err)
	}
	return out, nil
}

// GetSavedReport returns a report the viewer may see; a report they may not
// see is ErrSavedReportNotFound, exactly like one that does not exist.
func (db *DB) GetSavedReport(ctx context.Context, tenantID, id uuid.UUID, v ReportViewer) (SavedReport, error) {
	var out SavedReport
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanSavedReport(tx.QueryRow(ctx, `select `+savedReportColumns+` `+savedReportFrom+`
			where r.id = $1 and `+savedReportVisible, id, v.UserID, v.Role))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReport{}, ErrSavedReportNotFound
	}
	if err != nil {
		return SavedReport{}, fmt.Errorf("store: get saved report: %w", err)
	}
	return out, nil
}

// GetSavedReportSystem reads a report for the schedule runner, which acts
// for the workspace rather than for a person.
func (db *DB) GetSavedReportSystem(ctx context.Context, tenantID, id uuid.UUID) (SavedReport, error) {
	var out SavedReport
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanSavedReport(tx.QueryRow(ctx, `select `+savedReportColumns+` `+savedReportFrom+` where r.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReport{}, ErrSavedReportNotFound
	}
	if err != nil {
		return SavedReport{}, fmt.Errorf("store: get saved report: %w", err)
	}
	return out, nil
}

// ListSavedReports lists the reports the viewer may see, newest change first.
func (db *DB) ListSavedReports(ctx context.Context, tenantID uuid.UUID, v ReportViewer) ([]SavedReport, error) {
	out := []SavedReport{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// $1 is unused by the rule but keeps its placeholders the same in
		// every statement that embeds it.
		rows, err := tx.Query(ctx, `select `+savedReportColumns+` `+savedReportFrom+`
			where r.tenant_id = $1 and `+savedReportVisible+`
			order by r.updated_at desc limit 500`, tenantID, v.UserID, v.Role)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanSavedReport(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list saved reports: %w", err)
	}
	return out, nil
}

// UpdateSavedReport rewrites a report's name, description, spec and sharing.
// The caller has already checked the viewer may change it.
func (db *DB) UpdateSavedReport(ctx context.Context, r SavedReport) (SavedReport, error) {
	if r.Roles == nil {
		r.Roles = []string{}
	}
	var out SavedReport
	err := db.InTenant(ctx, r.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update saved_reports set name = $2, description = $3, spec = $4, visibility = $5, roles = $6,
			       builtin_id = $7, updated_at = now()
			where id = $1`, r.ID, r.Name, r.Description, r.Spec, r.Visibility, r.Roles, r.BuiltinID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		out, err = scanSavedReport(tx.QueryRow(ctx, `select `+savedReportColumns+` `+savedReportFrom+` where r.id = $1`, r.ID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReport{}, ErrSavedReportNotFound
	}
	if err != nil {
		return SavedReport{}, fmt.Errorf("store: update saved report: %w", err)
	}
	return out, nil
}

// DeleteSavedReport deletes a report with its schedules, files and links.
func (db *DB) DeleteSavedReport(ctx context.Context, tenantID, id uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from saved_reports where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSavedReportNotFound
		}
		return nil
	})
	if errors.Is(err, ErrSavedReportNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: delete saved report: %w", err)
	}
	return nil
}

// --- Schedules -----------------------------------------------------------------

// SavedReportSchedule delivers one saved report on a cadence.
type SavedReportSchedule struct {
	ID         uuid.UUID  `json:"id"`
	TenantID   uuid.UUID  `json:"-"`
	ReportID   uuid.UUID  `json:"report_id"`
	ReportName string     `json:"report_name"`
	Cadence    string     `json:"cadence"`
	Delivery   string     `json:"delivery"`
	Format     string     `json:"format"`
	Recipients []string   `json:"recipients"`
	Compare    bool       `json:"compare"`
	Enabled    bool       `json:"enabled"`
	NextRunAt  time.Time  `json:"next_run_at"`
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	LastError  string     `json:"last_error"`
	CreatedBy  *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

const savedScheduleColumns = `s.id, s.tenant_id, s.report_id, r.name, s.cadence, s.delivery, s.format, s.recipients,
	s.compare, s.enabled, s.next_run_at, s.last_run_at, s.last_error, s.created_by, s.created_at`

const savedScheduleFrom = `from saved_report_schedules s join saved_reports r on r.tenant_id = s.tenant_id and r.id = s.report_id`

func scanSavedSchedule(row pgx.Row) (SavedReportSchedule, error) {
	var s SavedReportSchedule
	err := row.Scan(&s.ID, &s.TenantID, &s.ReportID, &s.ReportName, &s.Cadence, &s.Delivery, &s.Format,
		&s.Recipients, &s.Compare, &s.Enabled, &s.NextRunAt, &s.LastRunAt, &s.LastError, &s.CreatedBy, &s.CreatedAt)
	if s.Recipients == nil {
		s.Recipients = []string{}
	}
	return s, err
}

// CreateSavedReportSchedule stores a schedule for a report.
func (db *DB) CreateSavedReportSchedule(ctx context.Context, s SavedReportSchedule) (SavedReportSchedule, error) {
	s.ID = NewID()
	if s.Recipients == nil {
		s.Recipients = []string{}
	}
	var out SavedReportSchedule
	err := db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into saved_report_schedules (id, tenant_id, report_id, cadence, delivery, format, recipients,
			                                    compare, enabled, next_run_at, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			s.ID, s.TenantID, s.ReportID, s.Cadence, s.Delivery, s.Format, s.Recipients, s.Compare, s.Enabled,
			s.NextRunAt, s.CreatedBy); err != nil {
			return err
		}
		var err error
		out, err = scanSavedSchedule(tx.QueryRow(ctx, `select `+savedScheduleColumns+` `+savedScheduleFrom+` where s.id = $1`, s.ID))
		return err
	})
	if err != nil {
		return SavedReportSchedule{}, fmt.Errorf("store: create saved report schedule: %w", err)
	}
	return out, nil
}

// ListSavedReportSchedules lists the schedules of the reports the viewer may
// see.
func (db *DB) ListSavedReportSchedules(ctx context.Context, tenantID uuid.UUID, v ReportViewer) ([]SavedReportSchedule, error) {
	out := []SavedReportSchedule{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+savedScheduleColumns+` `+savedScheduleFrom+`
			where s.tenant_id = $1 and `+savedReportVisible+`
			order by r.name, s.created_at`, tenantID, v.UserID, v.Role)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanSavedSchedule(rows)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list saved report schedules: %w", err)
	}
	return out, nil
}

// GetSavedReportSchedule returns one schedule of a report the viewer may see.
func (db *DB) GetSavedReportSchedule(ctx context.Context, tenantID, id uuid.UUID, v ReportViewer) (SavedReportSchedule, error) {
	var out SavedReportSchedule
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanSavedSchedule(tx.QueryRow(ctx, `select `+savedScheduleColumns+` `+savedScheduleFrom+`
			where s.id = $1 and `+savedReportVisible, id, v.UserID, v.Role))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReportSchedule{}, ErrSavedReportScheduleNotFound
	}
	if err != nil {
		return SavedReportSchedule{}, fmt.Errorf("store: get saved report schedule: %w", err)
	}
	return out, nil
}

// UpdateSavedReportSchedule rewrites a schedule's settings.
func (db *DB) UpdateSavedReportSchedule(ctx context.Context, s SavedReportSchedule) (SavedReportSchedule, error) {
	if s.Recipients == nil {
		s.Recipients = []string{}
	}
	var out SavedReportSchedule
	err := db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update saved_report_schedules set cadence = $2, delivery = $3, format = $4, recipients = $5,
			       compare = $6, enabled = $7, next_run_at = $8
			where id = $1`, s.ID, s.Cadence, s.Delivery, s.Format, s.Recipients, s.Compare, s.Enabled, s.NextRunAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		out, err = scanSavedSchedule(tx.QueryRow(ctx, `select `+savedScheduleColumns+` `+savedScheduleFrom+` where s.id = $1`, s.ID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReportSchedule{}, ErrSavedReportScheduleNotFound
	}
	if err != nil {
		return SavedReportSchedule{}, fmt.Errorf("store: update saved report schedule: %w", err)
	}
	return out, nil
}

// DeleteSavedReportSchedule deletes a schedule; its files stay.
func (db *DB) DeleteSavedReportSchedule(ctx context.Context, tenantID, id uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from saved_report_schedules where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSavedReportScheduleNotFound
		}
		return nil
	})
	if errors.Is(err, ErrSavedReportScheduleNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: delete saved report schedule: %w", err)
	}
	return nil
}

// ClaimDueSavedReportSchedules selects every enabled schedule due at now,
// across workspaces, and moves each one's next run forward in the same
// transaction (for update skip locked): the report-pack claim, for saved
// reports, so a run happens once however many replicas run the pass.
func (db *DB) ClaimDueSavedReportSchedules(ctx context.Context, now time.Time, limit int,
	next func(SavedReportSchedule) time.Time) ([]SavedReportSchedule, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []SavedReportSchedule
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+savedScheduleColumns+` `+savedScheduleFrom+`
			where s.enabled and s.next_run_at <= $1
			order by s.next_run_at
			limit $2
			for update of s skip locked`, now, limit)
		if err != nil {
			return err
		}
		var due []SavedReportSchedule
		for rows.Next() {
			s, err := scanSavedSchedule(rows)
			if err != nil {
				rows.Close()
				return err
			}
			due = append(due, s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, s := range due {
			if _, err := tx.Exec(ctx, `update saved_report_schedules set next_run_at = $2, last_run_at = $3 where id = $1`,
				s.ID, next(s), now); err != nil {
				return err
			}
		}
		out = due
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: claim due saved report schedules: %w", err)
	}
	return out, nil
}

// SetSavedReportScheduleError records the outcome of a run ("" for success).
func (db *DB) SetSavedReportScheduleError(ctx context.Context, tenantID, id uuid.UUID, msg string) error {
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update saved_report_schedules set last_error = $2 where id = $1`, id, msg)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set saved report schedule error: %w", err)
	}
	return nil
}

// --- Produced files ---------------------------------------------------------------

// SavedReportRun is one produced file. File is only filled by the reads
// that serve it.
type SavedReportRun struct {
	ID              uuid.UUID  `json:"id"`
	TenantID        uuid.UUID  `json:"-"`
	ReportID        uuid.UUID  `json:"report_id"`
	ScheduleID      *uuid.UUID `json:"schedule_id,omitempty"`
	ReportName      string     `json:"report_name"`
	Format          string     `json:"format"`
	Trigger         string     `json:"trigger"`
	PeriodFrom      time.Time  `json:"period_from"`
	PeriodTo        time.Time  `json:"period_to"`
	File            []byte     `json:"-"`
	SHA256          []byte     `json:"-"`
	Signature       []byte     `json:"-"`
	SignerKeyID     string     `json:"signer_key_id,omitempty"`
	Rows            int        `json:"rows"`
	SizeBytes       int        `json:"size_bytes"`
	GeneratedAt     time.Time  `json:"generated_at"`
	GeneratedBy     *uuid.UUID `json:"generated_by,omitempty"`
	GeneratedByMail string     `json:"generated_by_email,omitempty"`
	EmailedTo       []string   `json:"emailed_to"`
	EmailError      string     `json:"email_error,omitempty"`
}

const savedRunColumns = `x.id, x.tenant_id, x.report_id, x.schedule_id, x.report_name, x.format, x.trigger,
	x.period_from, x.period_to, x.sha256, x.signature, x.signer_key_id, x.row_count, octet_length(x.file),
	x.generated_at, x.generated_by, coalesce(gu.email, ''), x.emailed_to, x.email_error`

const savedRunFrom = `from saved_report_runs x
	left join users gu on gu.tenant_id = x.tenant_id and gu.id = x.generated_by`

func scanSavedRun(row pgx.Row) (SavedReportRun, error) {
	var r SavedReportRun
	err := row.Scan(&r.ID, &r.TenantID, &r.ReportID, &r.ScheduleID, &r.ReportName, &r.Format, &r.Trigger,
		&r.PeriodFrom, &r.PeriodTo, &r.SHA256, &r.Signature, &r.SignerKeyID, &r.Rows, &r.SizeBytes,
		&r.GeneratedAt, &r.GeneratedBy, &r.GeneratedByMail, &r.EmailedTo, &r.EmailError)
	if r.EmailedTo == nil {
		r.EmailedTo = []string{}
	}
	return r, err
}

// InsertSavedReportRun stores a produced file.
func (db *DB) InsertSavedReportRun(ctx context.Context, r SavedReportRun) (SavedReportRun, error) {
	r.ID = NewID()
	if r.GeneratedAt.IsZero() {
		r.GeneratedAt = time.Now().UTC()
	}
	var out SavedReportRun
	err := db.InTenant(ctx, r.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into saved_report_runs (id, tenant_id, report_id, schedule_id, report_name, format, trigger,
			    period_from, period_to, file, sha256, signature, signer_key_id, row_count, generated_at, generated_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			r.ID, r.TenantID, r.ReportID, r.ScheduleID, r.ReportName, r.Format, r.Trigger,
			r.PeriodFrom, r.PeriodTo, r.File, r.SHA256, r.Signature, r.SignerKeyID, r.Rows, r.GeneratedAt,
			r.GeneratedBy); err != nil {
			return err
		}
		var err error
		out, err = scanSavedRun(tx.QueryRow(ctx, `select `+savedRunColumns+` `+savedRunFrom+` where x.id = $1`, r.ID))
		return err
	})
	if err != nil {
		return SavedReportRun{}, fmt.Errorf("store: insert saved report run: %w", err)
	}
	out.File = r.File
	return out, nil
}

// ListSavedReportRuns lists the produced files of the reports the viewer may
// see, newest first; reportID narrows it to one report when not Nil.
func (db *DB) ListSavedReportRuns(ctx context.Context, tenantID, reportID uuid.UUID, v ReportViewer, limit int) ([]SavedReportRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []SavedReportRun{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+savedRunColumns+` `+savedRunFrom+`
			join saved_reports r on r.tenant_id = x.tenant_id and r.id = x.report_id
			where x.tenant_id = $1 and ($4 = '00000000-0000-0000-0000-000000000000'::uuid or x.report_id = $4)
			  and `+savedReportVisible+`
			order by x.generated_at desc limit $5`, tenantID, v.UserID, v.Role, reportID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanSavedRun(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list saved report runs: %w", err)
	}
	return out, nil
}

// GetSavedReportRunFile returns a produced file, bytes included, when the
// viewer may see the report it belongs to.
func (db *DB) GetSavedReportRunFile(ctx context.Context, tenantID, id uuid.UUID, v ReportViewer) (SavedReportRun, error) {
	var out SavedReportRun
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanSavedRun(tx.QueryRow(ctx, `select `+savedRunColumns+` `+savedRunFrom+`
			join saved_reports r on r.tenant_id = x.tenant_id and r.id = x.report_id
			where x.id = $1 and `+savedReportVisible, id, v.UserID, v.Role))
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select file from saved_report_runs where id = $1`, id).Scan(&out.File)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReportRun{}, ErrSavedReportRunNotFound
	}
	if err != nil {
		return SavedReportRun{}, fmt.Errorf("store: get saved report run: %w", err)
	}
	return out, nil
}

// MarkSavedReportRunEmailed records whom a scheduled file reached.
func (db *DB) MarkSavedReportRunEmailed(ctx context.Context, tenantID, id uuid.UUID, sent []string, emailErr string) error {
	if sent == nil {
		sent = []string{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update saved_report_runs set emailed_to = $2, email_error = $3 where id = $1`, id, sent, emailErr)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: mark saved report run emailed: %w", err)
	}
	return nil
}

// PurgeExpiredSavedReportRuns deletes produced files older than the
// workspace's report-pack keep period, except while a legal hold is in
// force: the same rule, and the same setting, as report packs.
func (db *DB) PurgeExpiredSavedReportRuns(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			delete from saved_report_runs x
			where x.generated_at < $1::timestamptz - make_interval(days => coalesce(
			        (select s.keep_days from report_pack_settings s where s.tenant_id = x.tenant_id), $2::int))
			  and not exists (select 1 from legal_holds h where h.tenant_id = x.tenant_id)`,
			now, DefaultPackKeepDays)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge expired saved report runs: %w", err)
	}
	return n, nil
}

// --- Share links ------------------------------------------------------------------

// SavedReportLink is one expiring link to a produced file.
type SavedReportLink struct {
	ID             uuid.UUID  `json:"id"`
	RunID          uuid.UUID  `json:"run_id"`
	ReportID       uuid.UUID  `json:"report_id"`
	ReportName     string     `json:"report_name"`
	Format         string     `json:"format"`
	Recipient      string     `json:"recipient"`
	CreatedBy      *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	Downloads      int        `json:"downloads"`
	LastDownloadAt *time.Time `json:"last_download_at,omitempty"`
}

const savedLinkColumns = `l.id, l.run_id, x.report_id, x.report_name, x.format, l.recipient, l.created_by,
	l.created_at, l.expires_at, l.revoked_at, l.downloads, l.last_download_at`

const savedLinkFrom = `from saved_report_links l
	join saved_report_runs x on x.tenant_id = l.tenant_id and x.id = l.run_id`

func scanSavedLink(row pgx.Row) (SavedReportLink, error) {
	var l SavedReportLink
	err := row.Scan(&l.ID, &l.RunID, &l.ReportID, &l.ReportName, &l.Format, &l.Recipient, &l.CreatedBy,
		&l.CreatedAt, &l.ExpiresAt, &l.RevokedAt, &l.Downloads, &l.LastDownloadAt)
	return l, err
}

// InsertSavedReportLink records a link whose token hashes to tokenHash.
func (db *DB) InsertSavedReportLink(ctx context.Context, tenantID, runID uuid.UUID, by *uuid.UUID, recipient string,
	tokenHash []byte, created, expires time.Time) (SavedReportLink, error) {
	id := NewID()
	var out SavedReportLink
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into saved_report_links (id, tenant_id, run_id, token_hash, recipient, created_by, created_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, tenantID, runID, tokenHash, recipient, by, created, expires); err != nil {
			return err
		}
		var err error
		out, err = scanSavedLink(tx.QueryRow(ctx, `select `+savedLinkColumns+` `+savedLinkFrom+` where l.id = $1`, id))
		return err
	})
	if err != nil {
		return SavedReportLink{}, fmt.Errorf("store: insert saved report link: %w", err)
	}
	return out, nil
}

// ListSavedReportLinks lists the links to files of reports the viewer may see.
func (db *DB) ListSavedReportLinks(ctx context.Context, tenantID uuid.UUID, v ReportViewer, limit int) ([]SavedReportLink, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out := []SavedReportLink{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+savedLinkColumns+` `+savedLinkFrom+`
			join saved_reports r on r.tenant_id = x.tenant_id and r.id = x.report_id
			where l.tenant_id = $1 and `+savedReportVisible+`
			order by l.created_at desc limit $4`, tenantID, v.UserID, v.Role, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			l, err := scanSavedLink(rows)
			if err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list saved report links: %w", err)
	}
	return out, nil
}

// RevokeSavedReportLink stops a link working at once.
func (db *DB) RevokeSavedReportLink(ctx context.Context, tenantID, id uuid.UUID, v ReportViewer, now time.Time) (SavedReportLink, error) {
	var out SavedReportLink
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanSavedLink(tx.QueryRow(ctx, `select `+savedLinkColumns+` `+savedLinkFrom+`
			join saved_reports r on r.tenant_id = x.tenant_id and r.id = x.report_id
			where l.id = $1 and `+savedReportVisible, id, v.UserID, v.Role))
		if err != nil {
			return err
		}
		if out.RevokedAt != nil {
			return ErrSavedReportLinkRevoked
		}
		if _, err := tx.Exec(ctx, `update saved_report_links set revoked_at = $2, revoked_by = $3 where id = $1`,
			id, now, v.UserID); err != nil {
			return err
		}
		out.RevokedAt = &now
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SavedReportLink{}, ErrSavedReportNotFound
	}
	if errors.Is(err, ErrSavedReportLinkRevoked) {
		return SavedReportLink{}, err
	}
	if err != nil {
		return SavedReportLink{}, fmt.Errorf("store: revoke saved report link: %w", err)
	}
	return out, nil
}

// RedeemSavedReportLink finds the file a token points at, refuses an
// expired or revoked link, and counts the download. It runs as the system
// role because the person redeeming it is outside every workspace: the token
// is the credential, and its hash is unique across workspaces.
func (db *DB) RedeemSavedReportLink(ctx context.Context, tokenHash []byte, now time.Time) (uuid.UUID, SavedReportLink, SavedReportRun, error) {
	var (
		tenantID uuid.UUID
		link     SavedReportLink
		run      SavedReportRun
	)
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select l.tenant_id from saved_report_links l where l.token_hash = $1`, tokenHash).
			Scan(&tenantID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSavedReportRunNotFound
			}
			return err
		}
		var err error
		link, err = scanSavedLink(tx.QueryRow(ctx, `select `+savedLinkColumns+` `+savedLinkFrom+`
			where l.token_hash = $1 and l.tenant_id = $2`, tokenHash, tenantID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSavedReportRunNotFound
		}
		if err != nil {
			return err
		}
		if link.RevokedAt != nil {
			return ErrSavedReportLinkRevoked
		}
		if !now.Before(link.ExpiresAt) {
			return ErrSavedReportLinkExpired
		}
		run, err = scanSavedRun(tx.QueryRow(ctx, `select `+savedRunColumns+` `+savedRunFrom+`
			where x.id = $1 and x.tenant_id = $2`, link.RunID, tenantID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSavedReportRunNotFound
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `select file from saved_report_runs where id = $1`, link.RunID).Scan(&run.File); err != nil {
			return err
		}
		link.Downloads++
		link.LastDownloadAt = &now
		_, err = tx.Exec(ctx, `update saved_report_links set downloads = downloads + 1, last_download_at = $2 where id = $1`,
			link.ID, now)
		return err
	})
	if errors.Is(err, ErrSavedReportRunNotFound) || errors.Is(err, ErrSavedReportLinkExpired) ||
		errors.Is(err, ErrSavedReportLinkRevoked) {
		return uuid.Nil, SavedReportLink{}, SavedReportRun{}, err
	}
	if err != nil {
		return uuid.Nil, SavedReportLink{}, SavedReportRun{}, fmt.Errorf("store: redeem saved report link: %w", err)
	}
	return tenantID, link, run, nil
}

// ReportRoleNames lists the custom role names defined in the workspace, for
// validating a report shared with roles.
func (db *DB) ReportRoleNames(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	out := []string{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from rbac_roles order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return err
			}
			out = append(out, n)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: report role names: %w", err)
	}
	return out, nil
}
