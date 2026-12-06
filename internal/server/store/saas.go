package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoSaaSSource means this workspace has not connected a location-name read.
var ErrNoSaaSSource = errors.New("store: no saas location source")

// SaaSSource is the saved read. The token is not on this struct.
type SaaSSource struct {
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// PutSaaSSource replaces the connection and forgets the previous names.
func (db *DB) PutSaaSSource(ctx context.Context, tenantID uuid.UUID, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into saas_source (tenant_id, base_url, token_sealed, connected_at)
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
		_, err = tx.Exec(ctx, `delete from saas_names where tenant_id = $1`, tenantID)
		return err
	})
}

// SaaSSource returns the connection and the sealed token.
func (db *DB) SaaSSource(ctx context.Context, tenantID uuid.UUID) (SaaSSource, []byte, error) {
	var c SaaSSource
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from saas_source where tenant_id = $1`, tenantID).
			Scan(&c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSaaSSource
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// ReplaceSaaSNames stores a successful read.
func (db *DB) ReplaceSaaSNames(ctx context.Context, tenantID uuid.UUID, connectedAt, at time.Time, names []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update saas_source set last_read_at = $3, last_error = '', read_count = $4
			where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, at, len(names))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNamesConnectionChanged
		}
		if _, err := tx.Exec(ctx, `delete from saas_names where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := tx.Exec(ctx, `
				insert into saas_names (tenant_id, name, read_at) values ($1, $2, $3)`,
				tenantID, name, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// NoteSaaSRead records a failed read. Stored names are left as they are.
func (db *DB) NoteSaaSRead(ctx context.Context, tenantID uuid.UUID, connectedAt time.Time, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update saas_source set last_error = $3 where tenant_id = $1 and connected_at = $2`, tenantID, connectedAt, readErr)
		return err
	})
}

// SaaSNames lists the names from the last successful read.
func (db *DB) SaaSNames(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from saas_names where tenant_id = $1 order by name`, tenantID)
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

// DeleteSaaSSource removes the connection and every stored name.
func (db *DB) DeleteSaaSSource(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from saas_source where tenant_id = $1`, tenantID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `delete from saas_names where tenant_id = $1`, tenantID)
		return err
	})
}
