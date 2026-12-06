package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoVectorSource means this workspace has not connected a vector-index read.
var ErrNoVectorSource = errors.New("store: no vector-index source")

// ErrNamesConnectionChanged means a connector's read outlived its connection.
var ErrNamesConnectionChanged = errors.New("store: the connector changed during the read")

// VectorSource is the saved read. The token is not on this struct.
type VectorSource struct {
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// PutVectorSource replaces the connection and forgets the previous names.
func (db *DB) PutVectorSource(ctx context.Context, tenantID uuid.UUID, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into vector_source (tenant_id, base_url, token_sealed, connected_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update set
				base_url = excluded.base_url,
				token_sealed = excluded.token_sealed,
				connected_at = excluded.connected_at,
				last_read_at = null,
				last_error = '',
				read_count = 0`,
			tenantID, baseURL, token, at)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `delete from vector_names where tenant_id = $1`, tenantID)
		return err
	})
}

// VectorSource returns the connection and the sealed token.
func (db *DB) VectorSource(ctx context.Context, tenantID uuid.UUID) (VectorSource, []byte, error) {
	var c VectorSource
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from vector_source where tenant_id = $1`, tenantID).
			Scan(&c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoVectorSource
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// ReplaceVectorNames stores a successful read.
func (db *DB) ReplaceVectorNames(ctx context.Context, tenantID uuid.UUID, connectedAt, at time.Time, names []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update vector_source set last_read_at = $3, last_error = '', read_count = $4
			where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, at, len(names))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNamesConnectionChanged
		}
		if _, err := tx.Exec(ctx, `delete from vector_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := tx.Exec(ctx, `
				insert into vector_names (tenant_id, name, read_at) values ($1, $2, $3)`,
				tenantID, name, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// NoteVectorRead records a failed read. Stored names are left as they are.
func (db *DB) NoteVectorRead(ctx context.Context, tenantID uuid.UUID, connectedAt time.Time, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update vector_source set last_error = $3 where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, readErr)
		return err
	})
}

// VectorNames lists the names from the last successful read.
func (db *DB) VectorNames(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from vector_names where tenant_id = $1 order by name`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			out = append(out, name)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteVectorSource removes the connection and every stored name.
func (db *DB) DeleteVectorSource(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from vector_source where tenant_id = $1`, tenantID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `delete from vector_names where tenant_id = $1`, tenantID)
		return err
	})
}
