package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ComplianceSnapshot is one tenant's control status on one day.
type ComplianceSnapshot struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"-"`
	TakenOn  time.Time `json:"taken_on"`
	TakenAt  time.Time `json:"taken_at"`
	// CreatedBy is nil for the scheduled run.
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`

	Total     int `json:"controls_total"`
	Satisfied int `json:"controls_satisfied"`
	Gaps      int `json:"controls_gaps"`
	Manual    int `json:"controls_manual"`
	Unknown   int `json:"controls_unknown"`

	// Document is the whole evaluation. Omitted from list responses, which is
	// why it is the last field and separately loaded: a year of history is a
	// year of full evaluations, and a trend chart wants the counts only.
	Document json.RawMessage `json:"document,omitempty"`
}

const snapshotColumns = `id, tenant_id, taken_on, taken_at, created_by,
	controls_total, controls_satisfied, controls_gaps, controls_manual, controls_unknown`

func scanSnapshot(row pgx.Row, withDocument bool, s *ComplianceSnapshot) error {
	if withDocument {
		return row.Scan(&s.ID, &s.TenantID, &s.TakenOn, &s.TakenAt, &s.CreatedBy,
			&s.Total, &s.Satisfied, &s.Gaps, &s.Manual, &s.Unknown, &s.Document)
	}
	return row.Scan(&s.ID, &s.TenantID, &s.TakenOn, &s.TakenAt, &s.CreatedBy,
		&s.Total, &s.Satisfied, &s.Gaps, &s.Manual, &s.Unknown)
}

// PutComplianceSnapshot records one day's status, or reports that the day
// already has one.
//
// taken is a no-op when the tenant already has a snapshot for that date, which
// is what makes the scheduled worker safe on every replica: the unique
// constraint decides, so there is no lease to hold and no window in which two
// replicas both think they should write. Idempotent by construction, the same
// way event ingest is.
func (db *DB) PutComplianceSnapshot(ctx context.Context, s ComplianceSnapshot) (taken bool, err error) {
	err = db.InTenant(ctx, s.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into compliance_snapshots (
				id, tenant_id, taken_on, created_by, document,
				controls_total, controls_satisfied, controls_gaps,
				controls_manual, controls_unknown)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			on conflict (tenant_id, taken_on) do nothing`,
			NewID(), s.TenantID, s.TakenOn, s.CreatedBy, s.Document,
			s.Total, s.Satisfied, s.Gaps, s.Manual, s.Unknown)
		if err != nil {
			return err
		}
		taken = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: put compliance snapshot: %w", err)
	}
	return taken, nil
}

// ComplianceHistory returns the counts over time, newest first, without the
// documents.
func (db *DB) ComplianceHistory(ctx context.Context, tenantID uuid.UUID, limit int) ([]ComplianceSnapshot, error) {
	if limit <= 0 || limit > 400 {
		limit = 90
	}

	var out []ComplianceSnapshot
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select `+snapshotColumns+` from compliance_snapshots
			 order by taken_on desc limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s ComplianceSnapshot
			if err := scanSnapshot(rows, false, &s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

// ComplianceSnapshotOn returns the snapshot for a date, document included.
//
// The date is matched exactly rather than "the most recent on or before", and
// that is deliberate: an auditor asking for 12 March should be told there is no
// record for 12 March, not handed 4 March's and left to notice the difference
// in a footer.
func (db *DB) ComplianceSnapshotOn(ctx context.Context, tenantID uuid.UUID, on time.Time) (ComplianceSnapshot, error) {
	var s ComplianceSnapshot
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return scanSnapshot(tx.QueryRow(ctx,
			`select `+snapshotColumns+`, document from compliance_snapshots
			 where taken_on = $1`, on), true, &s)
	})
	if err != nil {
		return ComplianceSnapshot{}, err
	}
	return s, nil
}

// TenantsNeedingSnapshot returns tenants with no snapshot for the given date.
//
// System-scoped, because the worker runs across every tenant. Returning only
// those that need one keeps the common case -- a fleet of tenants already done
// for today -- to a single query rather than one evaluation per tenant.
func (db *DB) TenantsNeedingSnapshot(ctx context.Context, on time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.id from tenants t
			where not exists (
				select 1 from compliance_snapshots s
				where s.tenant_id = t.id and s.taken_on = $1
			)
			order by t.id`, on)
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
