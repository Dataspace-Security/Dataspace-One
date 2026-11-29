package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CustomDetector is one detector a tenant's administrators defined: a
// keyword list or a pattern. See 0062_custom_detectors.sql.
type CustomDetector struct {
	ID             uuid.UUID  `json:"-"`
	TenantID       uuid.UUID  `json:"tenant_id"`
	Slug           string     `json:"slug"`
	Name           string     `json:"name"`
	Keywords       []string   `json:"keywords"`
	Pattern        string     `json:"pattern"`
	Context        []string   `json:"context"`
	RequireContext bool       `json:"require_context"`
	Label          string     `json:"label"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	CreatedBy      *uuid.UUID `json:"created_by,omitempty"`
}

// DetectorID is the id policies and the bundle use for it.
func (c CustomDetector) DetectorID() string { return detection.CustomPrefix + c.Slug }

// Spec compiles it to what the agent runs. Masked in full in any stored
// evidence: an administrator's keyword list can itself be sensitive.
func (c CustomDetector) Spec() detection.PatternSpec {
	return detection.PatternSpec{
		ID:              c.DetectorID(),
		Regex:           c.Pattern,
		Keywords:        c.Keywords,
		Context:         c.Context,
		RequireEvidence: c.RequireContext,
		Label:           c.Label,
		Redact:          detection.RedactAll,
	}
}

const customDetectorColumns = `id, tenant_id, slug, name, keywords, pattern, context,
	require_context, label, created_at, updated_at, created_by`

func scanCustomDetector(row pgx.Row) (CustomDetector, error) {
	var c CustomDetector
	err := row.Scan(&c.ID, &c.TenantID, &c.Slug, &c.Name, &c.Keywords, &c.Pattern, &c.Context,
		&c.RequireContext, &c.Label, &c.CreatedAt, &c.UpdatedAt, &c.CreatedBy)
	return c, err
}

// PutCustomDetector creates or replaces a detector, matched by slug.
func (db *DB) PutCustomDetector(ctx context.Context, c CustomDetector) (CustomDetector, error) {
	if c.Keywords == nil {
		c.Keywords = []string{}
	}
	if c.Context == nil {
		c.Context = []string{}
	}
	var out CustomDetector
	err := db.InTenant(ctx, c.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanCustomDetector(tx.QueryRow(ctx, `
			insert into custom_detectors (id, tenant_id, slug, name, keywords, pattern, context,
				require_context, label, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			on conflict (tenant_id, slug) do update
			set name = excluded.name, keywords = excluded.keywords, pattern = excluded.pattern,
			    context = excluded.context, require_context = excluded.require_context,
			    label = excluded.label, updated_at = now()
			returning `+customDetectorColumns,
			NewID(), c.TenantID, c.Slug, c.Name, c.Keywords, c.Pattern, c.Context,
			c.RequireContext, c.Label, c.CreatedBy))
		return err
	})
	if err != nil {
		return CustomDetector{}, fmt.Errorf("store: put custom detector: %w", err)
	}
	return out, nil
}

// ErrCustomDetectorExists is a create whose slug is already taken. Nothing
// is written: a create that replaced an existing detector would change what
// every policy naming it matches.
type ErrCustomDetectorExists struct{ Existing CustomDetector }

func (e *ErrCustomDetectorExists) Error() string {
	return fmt.Sprintf("store: custom detector %q already exists", e.Existing.Slug)
}

// ErrCustomDetectorStale is an edit made from a read that is no longer
// current: someone else saved the detector since.
type ErrCustomDetectorStale struct{ Current CustomDetector }

func (e *ErrCustomDetectorStale) Error() string {
	return fmt.Sprintf("store: custom detector %q changed since it was read", e.Current.Slug)
}

// CreateCustomDetector inserts a new detector, refusing a slug already in
// use with *ErrCustomDetectorExists.
func (db *DB) CreateCustomDetector(ctx context.Context, c CustomDetector) (CustomDetector, error) {
	if c.Keywords == nil {
		c.Keywords = []string{}
	}
	if c.Context == nil {
		c.Context = []string{}
	}
	var out CustomDetector
	err := db.InTenant(ctx, c.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanCustomDetector(tx.QueryRow(ctx, `
			insert into custom_detectors (id, tenant_id, slug, name, keywords, pattern, context,
				require_context, label, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			on conflict (tenant_id, slug) do nothing
			returning `+customDetectorColumns,
			NewID(), c.TenantID, c.Slug, c.Name, c.Keywords, c.Pattern, c.Context,
			c.RequireContext, c.Label, c.CreatedBy))
		if errors.Is(err, pgx.ErrNoRows) {
			existing, rerr := scanCustomDetector(tx.QueryRow(ctx,
				`select `+customDetectorColumns+` from custom_detectors where slug = $1`, c.Slug))
			if rerr != nil {
				return rerr
			}
			return &ErrCustomDetectorExists{Existing: existing}
		}
		return err
	})
	if err != nil {
		var exists *ErrCustomDetectorExists
		if errors.As(err, &exists) {
			return CustomDetector{}, err
		}
		return CustomDetector{}, fmt.Errorf("store: create custom detector: %w", err)
	}
	return out, nil
}

// UpdateCustomDetector replaces an existing detector, but only if it is
// still the version the editor read (its updated_at): otherwise
// *ErrCustomDetectorStale and nothing is written. pgx.ErrNoRows when the
// detector no longer exists.
func (db *DB) UpdateCustomDetector(ctx context.Context, c CustomDetector, expectedUpdatedAt time.Time) (CustomDetector, error) {
	if c.Keywords == nil {
		c.Keywords = []string{}
	}
	if c.Context == nil {
		c.Context = []string{}
	}
	var out CustomDetector
	err := db.InTenant(ctx, c.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		current, err := scanCustomDetector(tx.QueryRow(ctx,
			`select `+customDetectorColumns+` from custom_detectors where slug = $1 for update`, c.Slug))
		if err != nil {
			return err
		}
		if !current.UpdatedAt.Equal(expectedUpdatedAt) {
			return &ErrCustomDetectorStale{Current: current}
		}
		out, err = scanCustomDetector(tx.QueryRow(ctx, `
			update custom_detectors
			set name = $2, keywords = $3, pattern = $4, context = $5,
			    require_context = $6, label = $7,
			    updated_at = greatest(now(), updated_at + interval '1 microsecond')
			where slug = $1
			returning `+customDetectorColumns,
			c.Slug, c.Name, c.Keywords, c.Pattern, c.Context, c.RequireContext, c.Label))
		return err
	})
	if err != nil {
		var stale *ErrCustomDetectorStale
		if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &stale) {
			return CustomDetector{}, err
		}
		return CustomDetector{}, fmt.Errorf("store: update custom detector: %w", err)
	}
	return out, nil
}

// ListCustomDetectors returns a tenant's detectors by name.
func (db *DB) ListCustomDetectors(ctx context.Context, tenantID uuid.UUID) ([]CustomDetector, error) {
	out := []CustomDetector{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+customDetectorColumns+` from custom_detectors order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCustomDetector(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list custom detectors: %w", err)
	}
	return out, nil
}

// DeleteCustomDetector removes one by slug; pgx.ErrNoRows when absent.
func (db *DB) DeleteCustomDetector(ctx context.Context, tenantID uuid.UUID, slug string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from custom_detectors where slug = $1`, slug)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
