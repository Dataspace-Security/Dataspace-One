package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoCloudSource means this workspace has not connected a cloud API.
var ErrNoCloudSource = errors.New("store: no cloud source")

// CloudSource is the saved read-only connection. The token is not on this struct.
type CloudSource struct {
	Kind        string     `json:"kind"`
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// PutCloudSource replaces the connection and forgets the previous names.
func (db *DB) PutCloudSource(ctx context.Context, tenantID uuid.UUID, kind, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from cloud_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into cloud_source (tenant_id, kind, base_url, token_sealed, connected_at)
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

// CloudSource returns the connection and the sealed token.
func (db *DB) CloudSource(ctx context.Context, tenantID uuid.UUID) (CloudSource, []byte, error) {
	var c CloudSource
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select kind, base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from cloud_source where tenant_id = $1`, tenantID).
			Scan(&c.Kind, &c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoCloudSource
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// DeleteCloudSource removes the connection and every stored name.
func (db *DB) DeleteCloudSource(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from cloud_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from cloud_source where tenant_id = $1`, tenantID)
		return err
	})
}

// ReplaceCloudNames stores a successful read. The previous ones are removed.
// connectedAt is the connection the read was made on: a source disconnected
// or replaced while the read ran (a paged read can take a while) refuses the
// write with ErrNamesConnectionChanged, so nothing outlives its connection.
func (db *DB) ReplaceCloudNames(ctx context.Context, tenantID uuid.UUID, connectedAt, at time.Time, names []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update cloud_source set last_read_at = $3, last_error = '', read_count = $4
			where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, at, len(names))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNamesConnectionChanged
		}
		return replaceNames(ctx, tx, "cloud_names", tenantID, at, names)
	})
}

// NoteCloudRead records a failed read. Stored names are left as they are.
func (db *DB) NoteCloudRead(ctx context.Context, tenantID uuid.UUID, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update cloud_source set last_error = $2 where tenant_id = $1`, tenantID, readErr)
		return err
	})
}

// CloudNames lists the names from the last successful read.
func (db *DB) CloudNames(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from cloud_names where tenant_id = $1 order by name`, tenantID)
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
