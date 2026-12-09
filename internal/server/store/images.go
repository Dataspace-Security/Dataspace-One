package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoImageSource means this workspace has not connected a registry or a cluster API.
var ErrNoImageSource = errors.New("store: no image source")

// ImageSource is the saved read-only connection. The token is not on this struct.
type ImageSource struct {
	Kind        string     `json:"kind"`
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// PutImageSource replaces the workspace connection and forgets the previous names.
func (db *DB) PutImageSource(ctx context.Context, tenantID uuid.UUID, kind, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from image_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into image_source (tenant_id, kind, base_url, token_sealed, connected_at)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id) do update set
				kind = excluded.kind,
				base_url = excluded.base_url,
				token_sealed = excluded.token_sealed,
				connected_at = excluded.connected_at,
				last_read_at = null,
				last_error = '',
				read_count = 0`,
			tenantID, kind, baseURL, token, at)
		return err
	})
}

// ImageSource returns the connection and the sealed token.
func (db *DB) ImageSource(ctx context.Context, tenantID uuid.UUID) (ImageSource, []byte, error) {
	var c ImageSource
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select kind, base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from image_source where tenant_id = $1`, tenantID).
			Scan(&c.Kind, &c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoImageSource
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// DeleteImageSource removes the connection and every stored name.
func (db *DB) DeleteImageSource(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from image_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from image_source where tenant_id = $1`, tenantID)
		return err
	})
}

// ReplaceImageNames stores a successful read. The previous names are removed.
// connectedAt is the connection the read was made on: a source disconnected
// or replaced while the read ran (a paged read can take a while) refuses the
// write with ErrNamesConnectionChanged, so no names outlive their connection.
func (db *DB) ReplaceImageNames(ctx context.Context, tenantID uuid.UUID, connectedAt, at time.Time, names []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update image_source set last_read_at = $3, last_error = '', read_count = $4
			where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, at, len(names))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNamesConnectionChanged
		}
		return replaceNames(ctx, tx, "image_names", tenantID, at, names)
	})
}

// NoteImageRead records a failed read. Stored names are left as they are.
func (db *DB) NoteImageRead(ctx context.Context, tenantID uuid.UUID, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update image_source set last_error = $2 where tenant_id = $1`, tenantID, readErr)
		return err
	})
}

// ImageNames lists the names from the last successful read.
func (db *DB) ImageNames(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from image_names where tenant_id = $1 order by name`, tenantID)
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
