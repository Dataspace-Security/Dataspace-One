package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoMDM means this workspace has not connected an MDM.
var ErrNoMDM = errors.New("store: no MDM connection")

// MDMConnection is the saved read-only connection. The token is not on this
// struct; callers that must open it use MDMToken.
type MDMConnection struct {
	Kind        string     `json:"kind"`
	BaseURL     string     `json:"base_url"`
	ConnectedAt time.Time  `json:"connected_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ReadCount   int        `json:"read_count"`
}

// MDMPosture is the last matched report for one device.
type MDMPosture struct {
	State     string
	OSVersion string
	Encrypted *bool
	ReadAt    time.Time
}

// MDMMatch is one device the last read named.
type MDMMatch struct {
	DeviceID  uuid.UUID
	State     string
	OSVersion string
	Encrypted *bool
}

// MDMUnmanaged is a hostname the last MDM read named that matched no enrolled device.
type MDMUnmanaged struct {
	Hostname  string    `json:"hostname"`
	State     string    `json:"state"`
	OSVersion string    `json:"os_version"`
	Encrypted *bool     `json:"encrypted,omitempty"`
	ReadAt    time.Time `json:"read_at"`
}

// PutMDMConnection replaces the workspace connection.
func (db *DB) PutMDMConnection(ctx context.Context, tenantID uuid.UUID, kind, baseURL string, token []byte, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into mdm_connection (tenant_id, kind, base_url, token_sealed, connected_at)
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

// MDMConnection returns the connection and the sealed token.
func (db *DB) MDMConnection(ctx context.Context, tenantID uuid.UUID) (MDMConnection, []byte, error) {
	var c MDMConnection
	var token []byte
	var readAt *time.Time
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select kind, base_url, token_sealed, connected_at, last_read_at, last_error, read_count
			from mdm_connection where tenant_id = $1`, tenantID).
			Scan(&c.Kind, &c.BaseURL, &token, &c.ConnectedAt, &readAt, &c.LastError, &c.ReadCount)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoMDM
		}
		return err
	})
	c.LastReadAt = readAt
	return c, token, err
}

// DeleteMDMConnection removes the connection and every stored posture.
func (db *DB) DeleteMDMConnection(ctx context.Context, tenantID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from mdm_posture where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from mdm_unmanaged where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from mdm_connection where tenant_id = $1`, tenantID)
		return err
	})
}

// NoteMDMRead records a successful read or the error that stopped one.
// An error does not remove the posture already stored.
func (db *DB) NoteMDMRead(ctx context.Context, tenantID uuid.UUID, at time.Time, count int, readErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if readErr != "" {
			_, err := tx.Exec(ctx, `update mdm_connection set last_error = $2 where tenant_id = $1`, tenantID, readErr)
			return err
		}
		_, err := tx.Exec(ctx, `
			update mdm_connection set last_read_at = $2, last_error = '', read_count = $3
			where tenant_id = $1`, tenantID, at, count)
		return err
	})
}

// DeviceHostnames lists hostname to device id for matching a read.
func (db *DB) DeviceHostnames(ctx context.Context, tenantID uuid.UUID) (map[string][]uuid.UUID, error) {
	out := map[string][]uuid.UUID{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, hostname from devices
			where retired_at is null and hostname <> ''`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var name string
			if err := rows.Scan(&id, &name); err != nil {
				return err
			}
			key := strings.ToLower(strings.TrimSpace(name))
			out[key] = append(out[key], id)
		}
		return rows.Err()
	})
	return out, err
}

// ReplaceMDMPosture replaces the matches from a successful read.
func (db *DB) ReplaceMDMPosture(ctx context.Context, tenantID uuid.UUID, at time.Time, matches []MDMMatch) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from mdm_posture where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, m := range matches {
			if _, err := tx.Exec(ctx, `
				insert into mdm_posture (tenant_id, device_id, state, os_version, encrypted, read_at)
				values ($1, $2, $3, $4, $5, $6)`,
				tenantID, m.DeviceID, m.State, m.OSVersion, m.Encrypted, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReplaceMDMUnmanaged replaces hostnames from a successful read that did not
// match an enrolled device.
func (db *DB) ReplaceMDMUnmanaged(ctx context.Context, tenantID uuid.UUID, at time.Time, rows []MDMUnmanaged) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from mdm_unmanaged where tenant_id = $1`, tenantID); err != nil {
			return err
		}
		for _, u := range rows {
			host := strings.ToLower(strings.TrimSpace(u.Hostname))
			if host == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `
				insert into mdm_unmanaged (tenant_id, hostname, state, os_version, encrypted, read_at)
				values ($1, $2, $3, $4, $5, $6)
				on conflict (tenant_id, hostname) do update set
					state = excluded.state,
					os_version = excluded.os_version,
					encrypted = excluded.encrypted,
					read_at = excluded.read_at`,
				tenantID, host, u.State, u.OSVersion, u.Encrypted, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListMDMUnmanaged returns hostnames seen in MDM but not enrolled here.
func (db *DB) ListMDMUnmanaged(ctx context.Context, tenantID uuid.UUID) ([]MDMUnmanaged, error) {
	var out []MDMUnmanaged
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select hostname, state, os_version, encrypted, read_at
			from mdm_unmanaged order by hostname`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u MDMUnmanaged
			if err := rows.Scan(&u.Hostname, &u.State, &u.OSVersion, &u.Encrypted, &u.ReadAt); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// MDMPostureForDevice returns the last match. ErrNoMDM when this device was
// not in the last read; the caller distinguishes that from no connection.
func (db *DB) MDMPostureForDevice(ctx context.Context, tenantID, deviceID uuid.UUID) (MDMPosture, error) {
	var p MDMPosture
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select state, os_version, encrypted, read_at from mdm_posture
			where device_id = $1`, deviceID).Scan(&p.State, &p.OSVersion, &p.Encrypted, &p.ReadAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoMDM
		}
		return err
	})
	return p, err
}
