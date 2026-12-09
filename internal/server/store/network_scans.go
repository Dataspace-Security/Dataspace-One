package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SourceNetworkScan, SourceDHCP and SourceSCCM are the discovery sources
// 0480 added: an active scan from a designated agent, a DHCP lease file, and
// the SCCM (ConfigMgr) administration service.
const (
	SourceNetworkScan = "network_scan"
	SourceDHCP        = "dhcp"
	SourceSCCM        = "sccm"
)

// SetNetworkScanner marks or unmarks a device as an active network scanner
// (0480). It scans only while the workspace's network_scan capability is on
// as well.
func (db *DB) SetNetworkScanner(ctx context.Context, tenantID, deviceID uuid.UUID, on bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update devices set network_scanner = $2 where id = $1 and retired_at is null`, deviceID, on)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrDeviceNotFound
		}
		return err
	})
}

// IsNetworkScanner reports whether a live device is a designated scanner.
func (db *DB) IsNetworkScanner(ctx context.Context, tenantID, deviceID uuid.UUID) (bool, error) {
	var on bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select network_scanner and retired_at is null from devices where id = $1`, deviceID).Scan(&on)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// NetworkScan is one run a scanner reported.
type NetworkScan struct {
	ID              uuid.UUID `json:"id"`
	DeviceID        uuid.UUID `json:"device_id"`
	StartedAt       time.Time `json:"started_at"`
	FinishedAt      time.Time `json:"finished_at"`
	ReceivedAt      time.Time `json:"received_at"`
	Subnets         []string  `json:"subnets"`
	Probed          int       `json:"probed"`
	Found           int       `json:"found"`
	NewWithoutAgent int       `json:"new_without_agent"`
	ICMP            bool      `json:"icmp"`
	Error           string    `json:"error,omitempty"`
}

// RecordNetworkScan stores a run, keeping the newest 50 per device.
func (db *DB) RecordNetworkScan(ctx context.Context, tenantID uuid.UUID, s NetworkScan) error {
	if s.ID == uuid.Nil {
		s.ID = NewID()
	}
	if s.Subnets == nil {
		s.Subnets = []string{}
	}
	if len(s.Error) > 500 {
		s.Error = s.Error[:500]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into network_scans (id, tenant_id, device_id, started_at, finished_at, received_at,
			    subnets, probed, found, new_without_agent, icmp, error)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			s.ID, tenantID, s.DeviceID, s.StartedAt, s.FinishedAt, s.ReceivedAt, s.Subnets,
			s.Probed, s.Found, s.NewWithoutAgent, s.ICMP, s.Error); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			delete from network_scans where tenant_id = $1 and device_id = $2 and id not in (
			    select id from network_scans where tenant_id = $1 and device_id = $2
			    order by received_at desc limit 50)`, tenantID, s.DeviceID)
		return err
	})
}

// NetworkScanner is a designated scanner with its latest run, if any.
type NetworkScanner struct {
	DeviceID uuid.UUID    `json:"device_id"`
	Hostname string       `json:"hostname"`
	OS       string       `json:"os"`
	LastScan *NetworkScan `json:"last_scan,omitempty"`
}

// ListNetworkScanners returns the tenant's scanner devices by hostname, each
// with its newest run.
func (db *DB) ListNetworkScanners(ctx context.Context, tenantID uuid.UUID) ([]NetworkScanner, error) {
	out := []NetworkScanner{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, d.os,
			       s.id, s.started_at, s.finished_at, s.received_at, s.subnets, s.probed, s.found,
			       s.new_without_agent, s.icmp, s.error
			from devices d
			left join lateral (
			    select * from network_scans n where n.tenant_id = d.tenant_id and n.device_id = d.id
			    order by n.received_at desc limit 1) s on true
			where d.tenant_id = $1 and d.network_scanner and d.retired_at is null
			order by lower(d.hostname)`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n NetworkScanner
			var (
				id                    *uuid.UUID
				started, fin, recv    *time.Time
				subnets               []string
				probed, found, newOne *int
				icmp                  *bool
				errText               *string
			)
			if err := rows.Scan(&n.DeviceID, &n.Hostname, &n.OS, &id, &started, &fin, &recv, &subnets,
				&probed, &found, &newOne, &icmp, &errText); err != nil {
				return err
			}
			if id != nil {
				n.LastScan = &NetworkScan{ID: *id, DeviceID: n.DeviceID, StartedAt: *started, FinishedAt: *fin,
					ReceivedAt: *recv, Subnets: subnets, Probed: *probed, Found: *found,
					NewWithoutAgent: *newOne, ICMP: *icmp, Error: *errText}
				if n.LastScan.Subnets == nil {
					n.LastScan.Subnets = []string{}
				}
			}
			out = append(out, n)
		}
		return rows.Err()
	})
	return out, err
}
