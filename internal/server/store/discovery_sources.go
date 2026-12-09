package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoDiscoverySource is a kind this workspace has not connected.
var ErrNoDiscoverySource = errors.New("store: discovery source not connected")

// DiscoverySource is a saved connection, without its credential.
type DiscoverySource struct {
	Kind        string          `json:"kind"`
	Config      json.RawMessage `json:"config"`
	ConnectedAt time.Time       `json:"connected_at"`
	LastReadAt  *time.Time      `json:"last_read_at,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
	ReadCount   int             `json:"read_count"`
}

// PutDiscoverySource saves or replaces a connection.
func (db *DB) PutDiscoverySource(ctx context.Context, tenantID uuid.UUID, kind string, config []byte, sealed []byte, by *uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into discovery_sources (tenant_id, kind, config, secret_sealed, connected_at, connected_by)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id, kind) do update
			set config = excluded.config, secret_sealed = excluded.secret_sealed,
			    connected_at = excluded.connected_at, connected_by = excluded.connected_by,
			    last_read_at = null, last_error = '', read_count = 0`,
			tenantID, kind, config, sealed, now, by)
		return err
	})
}

// DiscoverySources lists the workspace's connections.
func (db *DB) DiscoverySources(ctx context.Context, tenantID uuid.UUID) ([]DiscoverySource, error) {
	var out []DiscoverySource
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select kind, config, connected_at, last_read_at, last_error, read_count
			from discovery_sources where tenant_id = $1 order by kind`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s DiscoverySource
			if err := rows.Scan(&s.Kind, &s.Config, &s.ConnectedAt, &s.LastReadAt, &s.LastError, &s.ReadCount); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

// DiscoverySourceSecret returns one connection and its sealed credential.
func (db *DB) DiscoverySourceSecret(ctx context.Context, tenantID uuid.UUID, kind string) (DiscoverySource, []byte, error) {
	var s DiscoverySource
	var sealed []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select kind, config, connected_at, last_read_at, last_error, read_count, secret_sealed
			from discovery_sources where tenant_id = $1 and kind = $2`, tenantID, kind).
			Scan(&s.Kind, &s.Config, &s.ConnectedAt, &s.LastReadAt, &s.LastError, &s.ReadCount, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoDiscoverySource
		}
		return err
	})
	return s, sealed, err
}

// DeleteDiscoverySource disconnects a source and removes the machines only it
// named; decisions about them go with them.
func (db *DB) DeleteDiscoverySource(ctx context.Context, tenantID uuid.UUID, kind string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from discovery_sources where tenant_id = $1 and kind = $2`, tenantID, kind)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoDiscoverySource
		}
		if _, err := tx.Exec(ctx, `delete from discovered_assets where tenant_id = $1 and source = $2`, tenantID, kind); err != nil {
			return err
		}
		// Groups it synced (0417) go with it: a policy naming one then
		// expands to nobody, the fail-open stance a removed group takes.
		_, err = tx.Exec(ctx, `delete from directory_sync_groups where tenant_id = $1 and source = $2`, tenantID, kind)
		return err
	})
}

// NoteDiscoveryRead records a read's outcome on the connection made at
// connectedAt; a connection replaced meanwhile is left alone.
func (db *DB) NoteDiscoveryRead(ctx context.Context, tenantID uuid.UUID, kind string, connectedAt, at time.Time, count int, readErr string) error {
	if len(readErr) > 500 {
		readErr = readErr[:500]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update discovery_sources
			set last_read_at = case when $5 = '' then $4 else last_read_at end,
			    read_count = case when $5 = '' then $6 else read_count end,
			    last_error = $5
			where tenant_id = $1 and kind = $2 and connected_at = $3`,
			tenantID, kind, connectedAt, at, readErr, count)
		return err
	})
}

// TenantsWithDiscoverySources lists tenants with at least one connection,
// for the scheduled read.
func (db *DB) TenantsWithDiscoverySources(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct tenant_id from discovery_sources`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}
