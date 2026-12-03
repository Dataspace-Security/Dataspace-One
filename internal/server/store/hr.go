package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoHRSource means this workspace has not connected a leaving-list read.
var ErrNoHRSource = errors.New("store: no leaving-list source")

// HRSource is the saved read. The token is not on this struct.
type HRSource struct {
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// PutHRSource replaces the connection and forgets the previous addresses.
func (db *DB) PutHRSource(ctx context.Context, tenantID uuid.UUID, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from hr_emails where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into hr_source (tenant_id, base_url, token_sealed, connected_at)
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

// HRSource returns the connection and the sealed token.
func (db *DB) HRSource(ctx context.Context, tenantID uuid.UUID) (HRSource, []byte, error) {
	var c HRSource
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from hr_source where tenant_id = $1`, tenantID).
			Scan(&c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoHRSource
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// DeleteHRSource removes the connection and every stored address.
func (db *DB) DeleteHRSource(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from hr_emails where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from hr_source where tenant_id = $1`, tenantID)
		return err
	})
}

// ReplaceHREmails stores a successful read.
func (db *DB) ReplaceHREmails(ctx context.Context, tenantID uuid.UUID, at time.Time, emails []string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from hr_emails where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, email := range emails {
			if _, err := tx.Exec(ctx, `
				insert into hr_emails (tenant_id, email, read_at) values ($1, $2, $3)`,
				tenantID, email, at); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			update hr_source set last_read_at = $2, last_error = '', read_count = $3
			where tenant_id = $1`, tenantID, at, len(emails))
		return err
	})
}

// NoteHRRead records a failed read. Stored addresses are left as they are.
func (db *DB) NoteHRRead(ctx context.Context, tenantID uuid.UUID, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update hr_source set last_error = $2 where tenant_id = $1`, tenantID, readErr)
		return err
	})
}

// HREmails lists the addresses from the last successful read.
func (db *DB) HREmails(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select email from hr_emails where tenant_id = $1 order by email`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var email string
			if err := rows.Scan(&email); err != nil {
				return err
			}
			out = append(out, email)
		}
		return rows.Err()
	})
	return out, err
}
