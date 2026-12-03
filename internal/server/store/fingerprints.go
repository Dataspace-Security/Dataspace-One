package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Fingerprint is one tenant's document fingerprint, as stored.
//
// Note what is absent: the document. This struct is the whole of what the
// server keeps, and there is nowhere in it for the text to live -- the same
// discipline Dataset applies to a customer record.
type Fingerprint struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
	Shingles int       `json:"shingles"`
	Hashes   int       `json:"hashes"`

	// Bits and SaltSealed are omitted from JSON. The console has no use for
	// either, and the filter would otherwise be serialised into every list
	// response -- the same reasoning Dataset's own fields give.
	Bits       []byte `json:"-"`
	SaltSealed []byte `json:"-"`
	// Passages are the exact passage hashes. Omitted from JSON, same as Bits.
	Passages []byte `json:"-"`

	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// SizeBytes is what the index costs in a bundle, for the console.
func (f Fingerprint) SizeBytes() int { return len(f.Bits) + len(f.Passages) }

// PutFingerprint stores or replaces a tenant's fingerprint.
//
// Replace rather than version, the same reasoning PutDataset gives: keeping
// yesterday's filter for a document that has since been revised would mean
// keeping fingerprints of every past version, which the tenant has no way to
// ask us to forget individually.
func (db *DB) PutFingerprint(ctx context.Context, f Fingerprint) (Fingerprint, error) {
	passages := f.Passages
	if passages == nil {
		passages = []byte{}
	}
	err := db.InTenant(ctx, f.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into fingerprints (id, tenant_id, name, shingles, bits, hashes,
			                          salt_sealed, passages, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			on conflict (tenant_id, name) do update
			set shingles    = excluded.shingles,
			    bits        = excluded.bits,
			    hashes      = excluded.hashes,
			    salt_sealed = excluded.salt_sealed,
			    passages    = excluded.passages,
			    updated_at  = now()
			returning id, created_at, updated_at`,
			NewID(), f.TenantID, f.Name, f.Shingles, f.Bits, f.Hashes,
			f.SaltSealed, passages, f.CreatedBy,
		).Scan(&f.ID, &f.CreatedAt, &f.UpdatedAt)
	})
	if err != nil {
		return Fingerprint{}, fmt.Errorf("store: put fingerprint: %w", err)
	}
	return f, nil
}

// ListFingerprints returns a tenant's fingerprints without their filters.
//
// The filter is left behind deliberately, the same reasoning ListDatasets
// gives: a list page that pulled the filter per row would be slow, and the
// bytes have no use outside bundle compilation.
func (db *DB) ListFingerprints(ctx context.Context, tenantID uuid.UUID) ([]Fingerprint, error) {
	var out []Fingerprint
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, name, shingles, hashes,
			       octet_length(bits) + octet_length(passages),
			       created_at, created_by, updated_at
			from fingerprints
			order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var (
				f    Fingerprint
				size int
			)
			if err := rows.Scan(&f.ID, &f.TenantID, &f.Name, &f.Shingles,
				&f.Hashes, &size, &f.CreatedAt, &f.CreatedBy, &f.UpdatedAt); err != nil {
				return err
			}
			// A zero-length slice of the right length, so SizeBytes reports the
			// index size without the row carrying it.
			f.Bits = make([]byte, size)
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// LoadFingerprints returns every one of a tenant's fingerprints with their
// full filters, for bundle compilation.
//
// Unlike LoadDatasets, there is no name list to prune against: v1 has no
// policy condition that references a fingerprint by name (see
// internal/agent/decision/fingerprints.go's own comment), so a bundle simply
// carries whichever fingerprints the tenant has configured, the same way it
// always carries its detector set.
func (db *DB) LoadFingerprints(ctx context.Context, tenantID uuid.UUID) ([]Fingerprint, error) {
	var out []Fingerprint
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, name, shingles, bits, hashes, salt_sealed,
			       passages, created_at, created_by, updated_at
			from fingerprints
			order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var f Fingerprint
			if err := rows.Scan(&f.ID, &f.TenantID, &f.Name, &f.Shingles,
				&f.Bits, &f.Hashes, &f.SaltSealed, &f.Passages, &f.CreatedAt,
				&f.CreatedBy, &f.UpdatedAt); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteFingerprint removes a tenant's fingerprint.
func (db *DB) DeleteFingerprint(ctx context.Context, tenantID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from fingerprints where name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
