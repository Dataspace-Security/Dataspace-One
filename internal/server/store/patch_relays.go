package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PatchRelay is one device serving package bytes to its site (0428).
type PatchRelay struct {
	DeviceID  uuid.UUID `json:"device_id"`
	Hostname  string    `json:"hostname"`
	Site      string    `json:"site"`
	Port      int       `json:"port"`
	Gateway   bool      `json:"gateway"`
	CacheMB   int       `json:"cache_mb"`
	Address   string    `json:"address,omitempty"` // last reported IP
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// ErrNoPatchSite: the device has not checked in to patch yet, so its site is
// not known.
var ErrNoPatchSite = errors.New("store: device has no patch site yet")

// SetPatchRelay makes a device its site's relay, or updates it.
func (db *DB) SetPatchRelay(ctx context.Context, tenantID, deviceID uuid.UUID, port int, gateway bool, cacheMB int, by string) (PatchRelay, error) {
	var r PatchRelay
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var site string
		if err := tx.QueryRow(ctx, `select site from patch_endpoints where endpoint_id = $1`, deviceID.String()).Scan(&site); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoPatchSite
			}
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into patch_relays (tenant_id, device_id, site, port, gateway, cache_mb, created_by)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, device_id) do update
			set site = excluded.site, port = excluded.port, gateway = excluded.gateway, cache_mb = excluded.cache_mb`,
			tenantID, deviceID, site, port, gateway, cacheMB, by)
		if err != nil {
			return err
		}
		rows, err := listRelays(ctx, tx, &deviceID)
		if err != nil || len(rows) == 0 {
			return fmt.Errorf("store: relay not readable after write: %w", err)
		}
		r = rows[0]
		return nil
	})
	return r, err
}

// RemovePatchRelay stops a device being a relay; false when it was not one.
func (db *DB) RemovePatchRelay(ctx context.Context, tenantID, deviceID uuid.UUID) (bool, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from patch_relays where device_id = $1`, deviceID)
		n = tag.RowsAffected()
		return err
	})
	return n > 0, err
}

// PatchRelays lists the workspace's relays.
func (db *DB) PatchRelays(ctx context.Context, tenantID uuid.UUID) ([]PatchRelay, error) {
	var out []PatchRelay
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = listRelays(ctx, tx, nil)
		return err
	})
	return out, err
}

// PatchRelayFor is the device's own relay assignment; nil when it is not one.
func (db *DB) PatchRelayFor(ctx context.Context, tenantID, deviceID uuid.UUID) (*PatchRelay, error) {
	var out *PatchRelay
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := listRelays(ctx, tx, &deviceID)
		if err == nil && len(rows) == 1 {
			out = &rows[0]
		}
		return err
	})
	return out, err
}

func listRelays(ctx context.Context, tx pgx.Tx, one *uuid.UUID) ([]PatchRelay, error) {
	q := `
		select r.device_id, coalesce(d.hostname, ''), r.site, r.port, r.gateway, r.cache_mb,
		       coalesce(f.ip_address, ''), r.created_at, r.created_by
		from patch_relays r
		left join devices d on d.tenant_id = r.tenant_id and d.id = r.device_id
		left join device_facts f on f.tenant_id = r.tenant_id and f.device_id = r.device_id`
	args := []any{}
	if one != nil {
		q += ` where r.device_id = $1`
		args = append(args, *one)
	}
	q += ` order by r.site, d.hostname`
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PatchRelay
	for rows.Next() {
		var r PatchRelay
		if err := rows.Scan(&r.DeviceID, &r.Hostname, &r.Site, &r.Port, &r.Gateway, &r.CacheMB, &r.Address, &r.CreatedAt, &r.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RelayURL is the address peers fetch from: https on the relay's last
// reported IP. "" when that IP is unknown or not a plain address.
func (r PatchRelay) RelayURL() string {
	ip := net.ParseIP(r.Address)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return "https://" + net.JoinHostPort(ip.String(), strconv.Itoa(r.Port))
}

// PeerSharing is one site's device-to-device sharing setting (0429).
type PeerSharing struct {
	Site      string    `json:"site"`
	Port      int       `json:"port"`
	CacheMB   int       `json:"cache_mb"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	// Devices is how many devices report this site.
	Devices int `json:"devices"`
}

// SetPeerSharing turns sharing on for a site, or updates it.
func (db *DB) SetPeerSharing(ctx context.Context, tenantID uuid.UUID, site string, port, cacheMB int, by string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into patch_peer_sharing (tenant_id, site, port, cache_mb, updated_by)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, site) do update
			set port = excluded.port, cache_mb = excluded.cache_mb, updated_at = now(), updated_by = excluded.updated_by`,
			tenantID, site, port, cacheMB, by)
		return err
	})
}

// RemovePeerSharing turns sharing off for a site; false when it was off.
func (db *DB) RemovePeerSharing(ctx context.Context, tenantID uuid.UUID, site string) (bool, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from patch_peer_sharing where site = $1`, site)
		n = tag.RowsAffected()
		return err
	})
	return n > 0, err
}

// PeerSharingSites lists the sites with sharing on, with how many devices
// each has.
func (db *DB) PeerSharingSites(ctx context.Context, tenantID uuid.UUID) ([]PeerSharing, error) {
	var out []PeerSharing
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.site, s.port, s.cache_mb, s.updated_at, s.updated_by,
			       (select count(*) from patch_endpoints e where e.site = s.site)
			from patch_peer_sharing s order by s.site`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PeerSharing
			if err := rows.Scan(&p.Site, &p.Port, &p.CacheMB, &p.UpdatedAt, &p.UpdatedBy, &p.Devices); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// PeerSharingFor is the sharing setting of the device's site; nil when off
// or the site is not known yet.
func (db *DB) PeerSharingFor(ctx context.Context, tenantID, deviceID uuid.UUID) (*PeerSharing, error) {
	var out *PeerSharing
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var p PeerSharing
		err := tx.QueryRow(ctx, `
			select s.site, s.port, s.cache_mb
			from patch_endpoints e join patch_peer_sharing s on s.tenant_id = e.tenant_id and s.site = e.site
			where e.endpoint_id = $1`, deviceID.String()).Scan(&p.Site, &p.Port, &p.CacheMB)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &p
		return nil
	})
	return out, err
}
