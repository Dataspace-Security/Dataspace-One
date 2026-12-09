package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SetNetworkObserver marks or unmarks a device as a network observer (0418).
func (db *DB) SetNetworkObserver(ctx context.Context, tenantID, deviceID uuid.UUID, on bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update devices set network_observer = $2 where id = $1 and retired_at is null`, deviceID, on)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrDeviceNotFound
		}
		return err
	})
}

// IsNetworkObserver reports whether a device is one.
func (db *DB) IsNetworkObserver(ctx context.Context, tenantID, deviceID uuid.UUID) (bool, error) {
	var on bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select network_observer from devices where id = $1`, deviceID).Scan(&on)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// EnrolledAddresses is the address each live device last reported, and the
// short names of every live device: what a neighbour must not be to count
// as a machine without the agent.
func (db *DB) EnrolledAddresses(ctx context.Context, tenantID uuid.UUID) (ips map[string]bool, names map[string]bool, err error) {
	ips, names = map[string]bool{}, map[string]bool{}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select coalesce(f.ip_address, ''), lower(split_part(d.hostname, '.', 1))
			from devices d left join device_facts f on f.device_id = d.id and f.tenant_id = d.tenant_id
			where d.retired_at is null`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ip, name string
			if err := rows.Scan(&ip, &name); err != nil {
				return err
			}
			if ip != "" {
				ips[ip] = true
			}
			if name != "" {
				names[name] = true
			}
		}
		return rows.Err()
	})
	return ips, names, err
}
