package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// gaps-p8, GC10: the deletion log, the data-request log and employee notice
// versions. See 0214 and 0215.

// RetentionRun is one sweep pass over one tenant: what it deleted, by kind.
// Counts only -- the log never holds what was deleted.
type RetentionRun struct {
	RanAt           time.Time `json:"ran_at"`
	Events          int64     `json:"events"`
	Evidence        int64     `json:"evidence"`
	Incidents       int64     `json:"incidents"`
	ArchivedEvents  int64     `json:"archived_events"`
	EmployeeReports int64     `json:"employee_reports"`
	Capped          []string  `json:"capped"`
	// Held is the scope of the legal hold in force during the pass:
	// "workspace", "scoped" or "" for none.
	Held string `json:"held"`
}

// Deleted is the total rows the pass removed.
func (r RetentionRun) Deleted() int64 {
	return r.Events + r.Evidence + r.Incidents + r.ArchivedEvents + r.EmployeeReports
}

// RecordRetentionRun appends one pass to the tenant's deletion log.
func (db *DB) RecordRetentionRun(ctx context.Context, tenantID uuid.UUID, r RetentionRun) error {
	if r.Capped == nil {
		r.Capped = []string{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into retention_runs (id, tenant_id, ran_at, events, evidence, incidents,
			       archived_events, employee_reports, capped, held)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			NewID(), tenantID, r.RanAt, r.Events, r.Evidence, r.Incidents,
			r.ArchivedEvents, r.EmployeeReports, r.Capped, r.Held)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: record retention run: %w", err)
	}
	return nil
}

// RetentionRunFilter narrows the deletion log.
type RetentionRunFilter struct {
	// DeletedOnly leaves out the passes that deleted nothing.
	DeletedOnly bool
	Limit       int
}

// ListRetentionRuns reads the tenant's deletion log, newest first.
func (db *DB) ListRetentionRuns(ctx context.Context, tenantID uuid.UUID, f RetentionRunFilter) ([]RetentionRun, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	out := []RetentionRun{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select ran_at, events, evidence, incidents, archived_events, employee_reports, capped, held
			from retention_runs
			where not $1::boolean
			   or events + evidence + incidents + archived_events + employee_reports > 0
			order by ran_at desc
			limit $2`, f.DeletedOnly, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RetentionRun
			if err := rows.Scan(&r.RanAt, &r.Events, &r.Evidence, &r.Incidents,
				&r.ArchivedEvents, &r.EmployeeReports, &r.Capped, &r.Held); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list retention runs: %w", err)
	}
	return out, nil
}

// LastRetentionRun is when the sweep last passed over the tenant, or nil.
func (db *DB) LastRetentionRun(ctx context.Context, tenantID uuid.UUID) (*time.Time, error) {
	var at *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select max(ran_at) from retention_runs`).Scan(&at)
	})
	if err != nil {
		return nil, fmt.Errorf("store: last retention run: %w", err)
	}
	return at, nil
}

// DSAR request kinds and outcomes (0214).
const (
	DSARKindExport    = "export"
	DSARKindExportZip = "export_zip"
	DSARKindErase     = "erase"

	DSAROutcomeExported = "exported"
	DSAROutcomeErased   = "erased"
	DSAROutcomeWithheld = "withheld"
)

// DSARRequest is one data-subject request an administrator ran.
type DSARRequest struct {
	ID   uuid.UUID `json:"id"`
	Kind string    `json:"kind"`
	// Subject is the person's address, or empty once they were erased.
	Subject          string    `json:"subject,omitempty"`
	Erased           bool      `json:"subject_erased"`
	RequestedAt      time.Time `json:"requested_at"`
	RequestedByEmail string    `json:"requested_by_email"`
	Outcome          string    `json:"outcome"`
	RowCount         int64     `json:"row_count"`
}

// RecordDSARRequest appends one request to the tenant's request log. The
// person is named unless a completed erasure of them already exists (a
// lookup run after an erasure must not write the erased address back).
func (db *DB) RecordDSARRequest(ctx context.Context, tenantID uuid.UUID, identifier string,
	kind, outcome string, rowCount int64, by *uuid.UUID, byEmail string) error {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	hash := SubjectHash(tenantID, identifier)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var erased bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from dsar_erasures
			               where subject_hash = $1 and withheld is null)`, hash).Scan(&erased); err != nil {
			return err
		}
		var subject *string
		if !erased && outcome != DSAROutcomeErased {
			subject = &identifier
		}
		_, err := tx.Exec(ctx, `
			insert into dsar_requests (id, tenant_id, kind, subject, subject_hash,
			       requested_by, requested_by_email, outcome, row_count)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			NewID(), tenantID, kind, subject, hash, by, byEmail, outcome, rowCount)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: record dsar request: %w", err)
	}
	return nil
}

// ListDSARRequests reads the tenant's request log since a time, newest
// first, with the total in that window.
func (db *DB) ListDSARRequests(ctx context.Context, tenantID uuid.UUID, since time.Time, limit int) ([]DSARRequest, int64, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	out := []DSARRequest{}
	var total int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select count(*) from dsar_requests where requested_at >= $1`,
			since).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select id, kind, coalesce(subject, ''), subject is null, requested_at,
			       requested_by_email, outcome, row_count
			from dsar_requests
			where requested_at >= $1
			order by requested_at desc
			limit $2`, since, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r DSARRequest
			if err := rows.Scan(&r.ID, &r.Kind, &r.Subject, &r.Erased, &r.RequestedAt,
				&r.RequestedByEmail, &r.Outcome, &r.RowCount); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: list dsar requests: %w", err)
	}
	return out, total, nil
}

// NoticeVersion is one published text of the employee notice.
type NoticeVersion struct {
	Version          int       `json:"version"`
	PublishedAt      time.Time `json:"published_at"`
	PublishedByEmail string    `json:"published_by_email"`
	ContactEmail     string    `json:"contact_email"`
	ExtraText        string    `json:"extra_text"`
}

// RecordNoticeVersionIfChanged appends a version when the notice as now
// published differs from the newest version (or there is none). Withdrawing
// the notice records nothing. Returns the current version (nil when the
// notice has never been published) and whether this call created it.
func (db *DB) RecordNoticeVersionIfChanged(ctx context.Context, tenantID uuid.UUID, s NoticeSettings,
	by *uuid.UUID, byEmail string, now time.Time) (*NoticeVersion, bool, error) {
	var out *NoticeVersion
	created := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// One publisher at a time per tenant, so two saves cannot claim the
		// same version number.
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 215))`,
			tenantID.String()); err != nil {
			return err
		}
		cur, err := latestNoticeVersionTx(ctx, tx)
		if err != nil {
			return err
		}
		if !s.Published {
			out = cur
			return nil
		}
		if cur != nil && cur.ContactEmail == s.ContactEmail && cur.ExtraText == s.ExtraText {
			out = cur
			return nil
		}
		next := 1
		if cur != nil {
			next = cur.Version + 1
		}
		v := NoticeVersion{Version: next, PublishedAt: now.UTC().Truncate(time.Microsecond),
			PublishedByEmail: byEmail, ContactEmail: s.ContactEmail, ExtraText: s.ExtraText}
		if _, err := tx.Exec(ctx, `
			insert into notice_versions (tenant_id, version, published_at, published_by,
			       published_by_email, contact_email, extra_text)
			values ($1, $2, $3, $4, $5, $6, $7)`,
			tenantID, v.Version, v.PublishedAt, by, v.PublishedByEmail, v.ContactEmail, v.ExtraText); err != nil {
			return err
		}
		out, created = &v, true
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("store: record notice version: %w", err)
	}
	return out, created, nil
}

func latestNoticeVersionTx(ctx context.Context, tx pgx.Tx) (*NoticeVersion, error) {
	var v NoticeVersion
	err := tx.QueryRow(ctx, `
		select version, published_at, published_by_email, contact_email, extra_text
		from notice_versions order by version desc limit 1`).
		Scan(&v.Version, &v.PublishedAt, &v.PublishedByEmail, &v.ContactEmail, &v.ExtraText)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// ListNoticeVersions reads every published version, newest first.
func (db *DB) ListNoticeVersions(ctx context.Context, tenantID uuid.UUID) ([]NoticeVersion, error) {
	out := []NoticeVersion{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select version, published_at, published_by_email, contact_email, extra_text
			from notice_versions order by version desc limit 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v NoticeVersion
			if err := rows.Scan(&v.Version, &v.PublishedAt, &v.PublishedByEmail,
				&v.ContactEmail, &v.ExtraText); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list notice versions: %w", err)
	}
	return out, nil
}

// CountTenantDevices counts how many of ids are devices of this tenant. RLS
// scopes the read, so another tenant's device id counts as absent.
func (db *DB) CountTenantDevices(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from devices where id = any($1)`, ids).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: count tenant devices: %w", err)
	}
	return n, nil
}
