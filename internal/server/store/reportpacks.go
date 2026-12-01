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

// Compliance report packs and their schedules (0110). The pack itself -- the
// PDF -- is built in internal/server/compliance; producing and delivering it
// is internal/server/reportpack. This file only stores them.

// ReportSchedule is one standing order for report packs.
type ReportSchedule struct {
	ID           uuid.UUID `json:"id"`
	TenantID     uuid.UUID `json:"-"`
	Name         string    `json:"name"`
	FrameworkIDs []string  `json:"framework_ids"`
	Cadence      string    `json:"cadence"`
	Delivery     string    `json:"delivery"`
	// Format is "pdf" or "csv_zip" (gaps-p8, GC3).
	Format         string     `json:"format"`
	Recipients     []string   `json:"recipients"`
	Enabled        bool       `json:"enabled"`
	NextRunAt      time.Time  `json:"next_run_at"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	CreatedBy      *uuid.UUID `json:"-"`
	CreatedByEmail string     `json:"created_by_email,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

const reportScheduleColumns = `s.id, s.tenant_id, s.name, s.framework_ids, s.cadence, s.delivery,
	s.format, s.recipients, s.enabled, s.next_run_at, s.last_run_at, coalesce(s.last_error, ''),
	s.created_by, coalesce(u.email, ''), s.created_at`

const reportScheduleFrom = `from report_pack_schedules s left join users u on u.id = s.created_by`

func scanReportSchedule(row pgx.Row) (ReportSchedule, error) {
	var s ReportSchedule
	err := row.Scan(&s.ID, &s.TenantID, &s.Name, &s.FrameworkIDs, &s.Cadence, &s.Delivery,
		&s.Format, &s.Recipients, &s.Enabled, &s.NextRunAt, &s.LastRunAt, &s.LastError,
		&s.CreatedBy, &s.CreatedByEmail, &s.CreatedAt)
	if s.Recipients == nil {
		s.Recipients = []string{}
	}
	return s, err
}

// ErrReportScheduleNotFound is returned for an id this tenant does not hold.
var ErrReportScheduleNotFound = errors.New("store: report schedule not found")

// CreateReportSchedule stores a new schedule. NextRunAt must be set by the
// caller, which owns the cadence arithmetic.
func (db *DB) CreateReportSchedule(ctx context.Context, s ReportSchedule) (ReportSchedule, error) {
	var out ReportSchedule
	err := db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into report_pack_schedules
				(id, tenant_id, name, framework_ids, cadence, delivery, recipients, enabled, next_run_at, created_by, format)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, s.TenantID, s.Name, s.FrameworkIDs, s.Cadence, s.Delivery, nonNilStrings(s.Recipients),
			s.Enabled, s.NextRunAt, s.CreatedBy, packFormatOr(s.Format)); err != nil {
			return err
		}
		var err error
		out, err = scanReportSchedule(tx.QueryRow(ctx,
			`select `+reportScheduleColumns+` `+reportScheduleFrom+` where s.id = $1`, id))
		return err
	})
	if err != nil {
		return ReportSchedule{}, fmt.Errorf("store: create report schedule: %w", err)
	}
	return out, nil
}

// UpdateReportSchedule replaces a schedule's editable fields. NextRunAt is
// written as given, so a caller that changed the cadence recomputes it.
func (db *DB) UpdateReportSchedule(ctx context.Context, s ReportSchedule) (ReportSchedule, error) {
	var out ReportSchedule
	err := db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update report_pack_schedules
			set name = $2, framework_ids = $3, cadence = $4, delivery = $5, recipients = $6,
			    enabled = $7, next_run_at = $8, format = $9, updated_at = now()
			where id = $1`,
			s.ID, s.Name, s.FrameworkIDs, s.Cadence, s.Delivery, nonNilStrings(s.Recipients),
			s.Enabled, s.NextRunAt, packFormatOr(s.Format))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrReportScheduleNotFound
		}
		out, err = scanReportSchedule(tx.QueryRow(ctx,
			`select `+reportScheduleColumns+` `+reportScheduleFrom+` where s.id = $1`, s.ID))
		return err
	})
	if errors.Is(err, ErrReportScheduleNotFound) {
		return ReportSchedule{}, err
	}
	if err != nil {
		return ReportSchedule{}, fmt.Errorf("store: update report schedule: %w", err)
	}
	return out, nil
}

// GetReportSchedule reads one schedule.
func (db *DB) GetReportSchedule(ctx context.Context, tenantID, id uuid.UUID) (ReportSchedule, error) {
	var out ReportSchedule
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanReportSchedule(tx.QueryRow(ctx,
			`select `+reportScheduleColumns+` `+reportScheduleFrom+` where s.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ReportSchedule{}, ErrReportScheduleNotFound
	}
	if err != nil {
		return ReportSchedule{}, fmt.Errorf("store: get report schedule: %w", err)
	}
	return out, nil
}

// DeleteReportSchedule removes a schedule. The packs it produced stay, with
// their schedule_id cleared: a deleted schedule is not a reason to lose the
// record of what it sent.
func (db *DB) DeleteReportSchedule(ctx context.Context, tenantID, id uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from report_pack_schedules where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrReportScheduleNotFound
		}
		return nil
	})
	if errors.Is(err, ErrReportScheduleNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: delete report schedule: %w", err)
	}
	return nil
}

// ListReportSchedules returns the tenant's schedules, oldest first.
func (db *DB) ListReportSchedules(ctx context.Context, tenantID uuid.UUID) ([]ReportSchedule, error) {
	out := []ReportSchedule{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+reportScheduleColumns+` `+reportScheduleFrom+
			` order by s.created_at, s.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanReportSchedule(rows)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list report schedules: %w", err)
	}
	return out, nil
}

// ClaimDueReportSchedules takes up to limit enabled schedules whose
// next_run_at has passed, across every tenant, and moves each one's
// next_run_at forward with next in the same statement.
//
// The claim is the whole concurrency story. The selection locks its rows
// with `for update skip locked` and the update commits the new next_run_at
// before anything is generated, so a second replica running the same pass
// either skips the locked rows or, once they commit, finds them no longer
// due. Each run happens once. The cost is that a replica that dies between
// the claim and the send loses that one run rather than repeating it -- the
// right way round for a job that emails a regulator's document to people
// outside the product.
//
// The returned schedules carry the next_run_at they were claimed at, which
// is the end of the period the run reports on.
func (db *DB) ClaimDueReportSchedules(ctx context.Context, now time.Time, limit int,
	next func(ReportSchedule) time.Time) ([]ReportSchedule, error) {

	if limit <= 0 {
		limit = 50
	}
	var out []ReportSchedule
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+reportScheduleColumns+` `+reportScheduleFrom+`
			where s.enabled and s.next_run_at <= $1
			order by s.next_run_at
			limit $2
			for update of s skip locked`, now, limit)
		if err != nil {
			return err
		}
		var due []ReportSchedule
		for rows.Next() {
			s, err := scanReportSchedule(rows)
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
			if _, err := tx.Exec(ctx, `
				update report_pack_schedules set next_run_at = $2, last_run_at = $3
				where id = $1`, s.ID, next(s), now); err != nil {
				return err
			}
		}
		out = due
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: claim due report schedules: %w", err)
	}
	return out, nil
}

// SetReportScheduleError records the outcome of a schedule's latest run:
// an empty message clears a previous error.
func (db *DB) SetReportScheduleError(ctx context.Context, tenantID, id uuid.UUID, msg string) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update report_pack_schedules set last_error = $2 where id = $1`,
			id, nullableTruncated(msg, 1000))
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set report schedule error: %w", err)
	}
	return nil
}

// ReportPack is one generated pack: the record, and the PDF on request.
type ReportPack struct {
	ID               uuid.UUID  `json:"id"`
	TenantID         uuid.UUID  `json:"-"`
	FrameworkID      string     `json:"framework_id"`
	FrameworkName    string     `json:"framework_name"`
	PeriodFrom       time.Time  `json:"-"`
	PeriodTo         time.Time  `json:"-"`
	GeneratedAt      time.Time  `json:"generated_at"`
	GeneratedBy      *uuid.UUID `json:"-"`
	GeneratedByEmail string     `json:"generated_by_email,omitempty"`
	ScheduleID       *uuid.UUID `json:"schedule_id,omitempty"`
	ScheduleName     string     `json:"schedule_name,omitempty"`
	Trigger          string     `json:"trigger"`
	// Format is "pdf" or "csv_zip"; the file's bytes are in PDF either way.
	Format     string   `json:"format"`
	Total      int      `json:"-"`
	Satisfied  int      `json:"-"`
	Gaps       int      `json:"-"`
	Manual     int      `json:"-"`
	Unknown    int      `json:"-"`
	SizeBytes  int      `json:"size_bytes"`
	SHA256     []byte   `json:"-"`
	EmailedTo  []string `json:"emailed_to"`
	EmailError string   `json:"email_error,omitempty"`
	// Signature is the deployment's Ed25519 signature over the pack's file
	// bytes (G-83); SignerKeyID names the key that produced it. Empty
	// signature means a pack produced before signing existed, or on a
	// deployment whose signing key is not loaded.
	Signature   []byte `json:"signature_b64,omitempty"`
	SignerKeyID string `json:"signer_key_id,omitempty"`
	// PDF is only loaded by ReportPackPDF.
	PDF []byte `json:"-"`
}

const reportPackColumns = `p.id, p.tenant_id, p.framework_id, p.framework_name, p.period_from, p.period_to,
	p.generated_at, p.generated_by, coalesce(u.email, ''), p.schedule_id, coalesce(s.name, ''),
	p.trigger, p.total, p.satisfied, p.gaps, p.manual, p.unknown, octet_length(p.pdf), p.sha256,
	p.emailed_to, coalesce(p.email_error, ''), p.format, p.signature, p.signer_key_id`

const reportPackFrom = `from report_packs p
	left join users u on u.id = p.generated_by
	left join report_pack_schedules s on s.id = p.schedule_id`

func scanReportPack(row pgx.Row) (ReportPack, error) {
	var p ReportPack
	err := row.Scan(&p.ID, &p.TenantID, &p.FrameworkID, &p.FrameworkName, &p.PeriodFrom, &p.PeriodTo,
		&p.GeneratedAt, &p.GeneratedBy, &p.GeneratedByEmail, &p.ScheduleID, &p.ScheduleName,
		&p.Trigger, &p.Total, &p.Satisfied, &p.Gaps, &p.Manual, &p.Unknown, &p.SizeBytes, &p.SHA256,
		&p.EmailedTo, &p.EmailError, &p.Format, &p.Signature, &p.SignerKeyID)
	if p.EmailedTo == nil {
		p.EmailedTo = []string{}
	}
	return p, err
}

// ErrReportPackNotFound is returned for a pack id this tenant does not hold.
var ErrReportPackNotFound = errors.New("store: report pack not found")

// InsertReportPack stores a generated pack and returns it as listed. The
// signature and signer_key_id are the deployment's Ed25519 signature over
// p.PDF and the id of the key that produced it (G-83); both empty when the
// pack was produced without a signing key.
func (db *DB) InsertReportPack(ctx context.Context, p ReportPack) (ReportPack, error) {
	var out ReportPack
	err := db.InTenant(ctx, p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into report_packs
				(id, tenant_id, framework_id, framework_name, period_from, period_to, generated_at,
				 generated_by, schedule_id, trigger, total, satisfied, gaps, manual, unknown,
				 pdf, sha256, format, signature, signer_key_id)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
			id, p.TenantID, p.FrameworkID, p.FrameworkName, p.PeriodFrom, p.PeriodTo, p.GeneratedAt,
			p.GeneratedBy, p.ScheduleID, p.Trigger, p.Total, p.Satisfied, p.Gaps, p.Manual, p.Unknown,
			p.PDF, p.SHA256, packFormatOr(p.Format),
			nonNilBytes(p.Signature), clipText(p.SignerKeyID, 64)); err != nil {
			return err
		}
		var err error
		out, err = scanReportPack(tx.QueryRow(ctx,
			`select `+reportPackColumns+` `+reportPackFrom+` where p.id = $1`, id))
		return err
	})
	if err != nil {
		return ReportPack{}, fmt.Errorf("store: insert report pack: %w", err)
	}
	return out, nil
}

// MarkReportPackEmailed records where a pack was sent, and the error for
// any recipient it could not be sent to.
func (db *DB) MarkReportPackEmailed(ctx context.Context, tenantID, id uuid.UUID, to []string, emailErr string) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update report_packs set emailed_to = $2, email_error = $3 where id = $1`,
			id, nonNilStrings(to), nullableTruncated(emailErr, 1000))
		return err
	})
	if err != nil {
		return fmt.Errorf("store: mark report pack emailed: %w", err)
	}
	return nil
}

// ListReportPacks returns the pack history, newest first, without the PDFs.
func (db *DB) ListReportPacks(ctx context.Context, tenantID uuid.UUID, limit int) ([]ReportPack, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []ReportPack{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+reportPackColumns+` `+reportPackFrom+
			` order by p.generated_at desc, p.id limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			p, err := scanReportPack(rows)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list report packs: %w", err)
	}
	return out, nil
}

// ReportPackPDF returns one pack with its PDF.
func (db *DB) ReportPackPDF(ctx context.Context, tenantID, id uuid.UUID) (ReportPack, error) {
	var out ReportPack
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanReportPack(tx.QueryRow(ctx,
			`select `+reportPackColumns+` `+reportPackFrom+` where p.id = $1`, id))
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select pdf from report_packs where id = $1`, id).Scan(&out.PDF)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ReportPack{}, ErrReportPackNotFound
	}
	if err != nil {
		return ReportPack{}, fmt.Errorf("store: report pack pdf: %w", err)
	}
	return out, nil
}

// PurgeReportPacksBefore deletes packs generated before cutoff, across every
// tenant. System-scoped: the app role cannot delete a pack at all.
func (db *DB) PurgeReportPacksBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from report_packs where generated_at < $1`, cutoff)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge report packs: %w", err)
	}
	return n, nil
}

// DatedFramework is one framework's stored evaluation on one day, as the
// daily compliance snapshot recorded it.
type DatedFramework struct {
	On       time.Time
	Document json.RawMessage
}

// FrameworkHistory returns the stored daily evaluations of one framework
// between from and to inclusive, oldest first. Only that framework's part of
// each snapshot document is read, so a quarter of history is a quarter of
// one framework rather than a quarter of every one.
func (db *DB) FrameworkHistory(ctx context.Context, tenantID uuid.UUID, frameworkID string, from, to time.Time) ([]DatedFramework, error) {
	var out []DatedFramework
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.taken_on, fw
			from compliance_snapshots s,
			     lateral jsonb_array_elements(
			         case when jsonb_typeof(s.document->'frameworks') = 'array'
			              then s.document->'frameworks' else '[]'::jsonb end) fw
			where s.taken_on between $1 and $2 and fw->>'id' = $3
			order by s.taken_on`, from, to, frameworkID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DatedFramework
			if err := rows.Scan(&d.On, &d.Document); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: framework history: %w", err)
	}
	return out, nil
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// nonNilBytes keeps a NOT NULL bytea column out of the realm of SQL NULL:
// an empty signature is stored as the zero-length bytea, which scans back as
// an empty slice rather than nil.
func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}
