package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Dataset is one tenant's exact-match index, as stored.
//
// Note what is absent: the rows. This struct is the whole of what the server
// keeps, and there is nowhere in it for a customer record to live.
type Dataset struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
	Fields   []string  `json:"fields"`
	Records  int       `json:"records"`
	Hashes   int       `json:"hashes"`
	// Linked is whether the index requires a match's values to come from one
	// record (edm.Index.Linked). The console shows it, so a tenant can see
	// which datasets still match the older, looser way.
	Linked bool `json:"linked"`

	// Bits and SaltSealed are omitted from JSON. The console has no use for
	// either, and the filter is a megabyte that would otherwise be serialised
	// into every list response.
	Bits       []byte `json:"-"`
	SaltSealed []byte `json:"-"`

	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// SizeBytes is what the index costs in a bundle, for the console.
func (d Dataset) SizeBytes() int { return len(d.Bits) }

// PutDataset stores or replaces a tenant's index.
//
// Replace rather than version: a dataset is a mirror of a system of record that
// the tenant re-exports nightly, and keeping yesterday's filter would mean
// keeping a record of who was a customer yesterday -- which is the opposite of
// what a tenant hands us this data to achieve.
func (db *DB) PutDataset(ctx context.Context, d Dataset) (Dataset, error) {
	fields, err := json.Marshal(d.Fields)
	if err != nil {
		return Dataset{}, fmt.Errorf("store: encode dataset fields: %w", err)
	}

	err = db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into edm_datasets (id, tenant_id, name, fields, records, bits, hashes,
			                          salt_sealed, created_by, linked)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			on conflict (tenant_id, name) do update
			set fields      = excluded.fields,
			    records     = excluded.records,
			    bits        = excluded.bits,
			    hashes      = excluded.hashes,
			    salt_sealed = excluded.salt_sealed,
			    linked      = excluded.linked,
			    updated_at  = now()
			returning id, created_at, updated_at`,
			NewID(), d.TenantID, d.Name, fields, d.Records, d.Bits, d.Hashes,
			d.SaltSealed, d.CreatedBy, d.Linked,
		).Scan(&d.ID, &d.CreatedAt, &d.UpdatedAt)
	})
	if err != nil {
		return Dataset{}, fmt.Errorf("store: put dataset: %w", err)
	}
	return d, nil
}

// ListDatasets returns a tenant's datasets without their filters.
//
// The filter is left behind deliberately: a list page that pulled a megabyte
// per row would be slow, and the bytes have no use outside bundle compilation.
func (db *DB) ListDatasets(ctx context.Context, tenantID uuid.UUID) ([]Dataset, error) {
	var out []Dataset
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, name, fields, records, hashes,
			       octet_length(bits), created_at, created_by, updated_at, linked
			from edm_datasets
			order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var (
				d      Dataset
				fields []byte
				size   int
			)
			if err := rows.Scan(&d.ID, &d.TenantID, &d.Name, &fields, &d.Records,
				&d.Hashes, &size, &d.CreatedAt, &d.CreatedBy, &d.UpdatedAt, &d.Linked); err != nil {
				return err
			}
			if err := json.Unmarshal(fields, &d.Fields); err != nil {
				return err
			}
			// A zero-length slice of the right length, so SizeBytes reports the
			// index size without the row carrying it.
			d.Bits = make([]byte, size)
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// LoadDatasets returns the full indexes, for bundle compilation.
func (db *DB) LoadDatasets(ctx context.Context, tenantID uuid.UUID, names []string) ([]Dataset, error) {
	if len(names) == 0 {
		return nil, nil
	}

	var out []Dataset
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, name, fields, records, bits, hashes, salt_sealed,
			       created_at, created_by, updated_at, linked
			from edm_datasets
			where name = any($1)
			order by name`, names)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var (
				d      Dataset
				fields []byte
			)
			if err := rows.Scan(&d.ID, &d.TenantID, &d.Name, &fields, &d.Records,
				&d.Bits, &d.Hashes, &d.SaltSealed, &d.CreatedAt, &d.CreatedBy,
				&d.UpdatedAt, &d.Linked); err != nil {
				return err
			}
			if err := json.Unmarshal(fields, &d.Fields); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteDataset removes a tenant's index.
//
// Policies that named it keep working and stop matching, rather than failing:
// a deleted dataset leaves the evaluator with no hit for that name, which the
// data condition treats as "did not match". A policy that started blocking
// everything because its dataset went away would be the worse outcome.
func (db *DB) DeleteDataset(ctx context.Context, tenantID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from edm_datasets where name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
