package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FileKey is one workspace file key, still sealed.
type FileKey struct {
	ID        uuid.UUID
	Sealed    []byte
	CreatedAt time.Time
	CreatedBy string
}

// FileKeys returns the tenant's file keys, newest (current) first.
func (db *DB) FileKeys(ctx context.Context, tenantID uuid.UUID) ([]FileKey, error) {
	var out []FileKey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, key_sealed, created_at, created_by from tenant_file_keys
			where tenant_id = $1 order by created_at desc, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k FileKey
			if err := rows.Scan(&k.ID, &k.Sealed, &k.CreatedAt, &k.CreatedBy); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// AddFileKey stores a new sealed key, which becomes the current one.
func (db *DB) AddFileKey(ctx context.Context, tenantID uuid.UUID, sealed []byte, by string) (FileKey, error) {
	k := FileKey{ID: NewID(), Sealed: sealed, CreatedBy: by}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `insert into tenant_file_keys (id, tenant_id, key_sealed, created_by)
			values ($1, $2, $3, $4) returning created_at`, k.ID, tenantID, sealed, by).Scan(&k.CreatedAt)
	})
	return k, err
}
