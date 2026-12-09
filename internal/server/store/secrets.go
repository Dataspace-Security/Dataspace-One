package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoSecretSource means this workspace has not connected a secret-name read.
var ErrNoSecretSource = errors.New("store: no secret-name source")

// SecretSource is the saved read. The token is not on this struct.
type SecretSource struct {
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// PutSecretSource replaces the connection and forgets the previous names.
func (db *DB) PutSecretSource(ctx context.Context, tenantID uuid.UUID, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from secret_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into secret_source (tenant_id, base_url, token_sealed, connected_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update set
				base_url = excluded.base_url,
				token_sealed = excluded.token_sealed,
				connected_at = excluded.connected_at,
				last_read_at = null,
				last_error = '',
				read_count = 0`,
			tenantID, baseURL, token, at)
		return err
	})
}

// SecretSource returns the connection and the sealed token.
func (db *DB) SecretSource(ctx context.Context, tenantID uuid.UUID) (SecretSource, []byte, error) {
	var c SecretSource
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from secret_source where tenant_id = $1`, tenantID).
			Scan(&c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSecretSource
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// DeleteSecretSource removes the connection and every stored name.
func (db *DB) DeleteSecretSource(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from secret_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from secret_source where tenant_id = $1`, tenantID)
		return err
	})
}

// ReplaceSecretNames stores a successful read. The previous ones are removed.
// connectedAt is the connection the read was made on: a source disconnected
// or replaced while the read ran (a paged read can take a while) refuses the
// write with ErrNamesConnectionChanged, so nothing outlives its connection.
func (db *DB) ReplaceSecretNames(ctx context.Context, tenantID uuid.UUID, connectedAt, at time.Time, names []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update secret_source set last_read_at = $3, last_error = '', read_count = $4
			where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, at, len(names))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNamesConnectionChanged
		}
		return replaceNames(ctx, tx, "secret_names", tenantID, at, names)
	})
}

// NoteSecretRead records a failed read. Stored names are left as they are.
func (db *DB) NoteSecretRead(ctx context.Context, tenantID uuid.UUID, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update secret_source set last_error = $2 where tenant_id = $1`, tenantID, readErr)
		return err
	})
}

// SecretNames lists the names from the last successful read.
func (db *DB) SecretNames(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from secret_names where tenant_id = $1 order by name`, tenantID)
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
