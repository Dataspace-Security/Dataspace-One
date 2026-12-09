package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Discovered-asset sources (0409).
const (
	SourceCSV     = "csv"
	SourceIntune  = "intune"
	SourceJamf    = "jamf"
	SourceEntra   = "entra"
	SourceAzure   = "azure"
	SourceAWS     = "aws"
	SourceGCP     = "gcp"
	SourceNetwork = "network"
	SourceLDAP    = "ldap"
)

// Discovered-asset states.
const (
	AssetNew             = "new"
	AssetDeployRequested = "deploy_requested"
	AssetDismissed       = "dismissed"
)

// DiscoveredInput is one machine a source read named, already cleaned
// (discovery.Clean): HostKey is discovery.HostKey(Hostname).
type DiscoveredInput struct {
	SourceRef, Hostname, HostKey, OS, IPAddress, MACAddress, Department, Location string
}

// DiscoveredAsset is a stored row, with the live match.
type DiscoveredAsset struct {
	ID            uuid.UUID  `json:"id"`
	Source        string     `json:"source"`
	SourceRef     string     `json:"source_ref"`
	Hostname      string     `json:"hostname"`
	HostKey       string     `json:"host_key"`
	OS            string     `json:"os"`
	IPAddress     string     `json:"ip_address,omitempty"`
	MACAddress    string     `json:"mac_address,omitempty"`
	Department    string     `json:"department,omitempty"`
	Location      string     `json:"location,omitempty"`
	FirstSeenAt   time.Time  `json:"first_seen_at"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
	State         string     `json:"state"`
	StateReason   string     `json:"state_reason,omitempty"`
	StateAt       *time.Time `json:"state_at,omitempty"`
	MatchedDevice *uuid.UUID `json:"matched_device_id,omitempty"`
}

// ReplaceDiscovered stores a source's read. Rows are upserted on
// (source, source_ref); with replace, the source's rows the read did not name
// are removed (a full read of a directory or a cloud account), without it they
// stay (an import of part of the estate). A new row for a machine already
// dismissed under another source starts dismissed, so one decision covers the
// machine however many systems name it. It returns the rows that are new and
// match no enrolled device: the machines to tell someone about.
func (db *DB) ReplaceDiscovered(ctx context.Context, tenantID uuid.UUID, source string, rows []DiscoveredInput, replace bool, now time.Time) ([]DiscoveredAsset, error) {
	var added []DiscoveredAsset
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		refs := make([]string, 0, len(rows))
		for _, r := range rows {
			refs = append(refs, r.SourceRef)
			var id uuid.UUID
			var inserted bool
			err := tx.QueryRow(ctx, `
				insert into discovered_assets (id, tenant_id, source, source_ref, hostname, host_key, os,
				    ip_address, mac_address, department, location, first_seen_at, last_seen_at,
				    state, state_reason, state_at)
				select $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12,
				       coalesce(prior.state, 'new'), coalesce(prior.state_reason, ''), prior.state_at
				from (select 1) one
				left join lateral (
				    select state, state_reason, state_at from discovered_assets
				    where tenant_id = $2 and $6 <> '' and host_key = $6 and state = 'dismissed'
				    limit 1) prior on true
				on conflict (tenant_id, source, source_ref) do update
				set hostname = excluded.hostname, host_key = excluded.host_key, os = excluded.os,
				    ip_address = excluded.ip_address, mac_address = excluded.mac_address,
				    department = excluded.department, location = excluded.location,
				    last_seen_at = excluded.last_seen_at
				returning id, (xmax = 0)`,
				NewID(), tenantID, source, r.SourceRef, r.Hostname, r.HostKey, r.OS, r.IPAddress,
				r.MACAddress, r.Department, r.Location, now).Scan(&id, &inserted)
			if err != nil {
				return fmt.Errorf("upsert %q: %w", r.SourceRef, err)
			}
			if inserted {
				added = append(added, DiscoveredAsset{ID: id, Source: source, SourceRef: r.SourceRef,
					Hostname: r.Hostname, HostKey: r.HostKey, OS: r.OS, Department: r.Department, Location: r.Location})
			}
		}
		if replace {
			if _, err := tx.Exec(ctx, `
				delete from discovered_assets
				where tenant_id = $1 and source = $2 and not (source_ref = any($3::text[]))`,
				tenantID, source, refs); err != nil {
				return err
			}
		}
		// Of the new rows, the ones that are machines with no agent.
		if len(added) == 0 {
			return nil
		}
		ids := make([]uuid.UUID, len(added))
		for i, a := range added {
			ids[i] = a.ID
		}
		unmatched := map[uuid.UUID]bool{}
		qr, err := tx.Query(ctx, `
			select a.id from discovered_assets a
			where a.id = any($1::uuid[]) and a.state = 'new'
			  and not exists (select 1 from devices d
			      where d.tenant_id = a.tenant_id and d.retired_at is null and a.host_key <> ''
			        and lower(split_part(d.hostname, '.', 1)) = a.host_key)
			  and not exists (select 1 from discovered_assets o
			      where o.tenant_id = a.tenant_id and o.id <> a.id and a.host_key <> ''
			        and o.host_key = a.host_key and o.first_seen_at < $2)`, ids, now)
		if err != nil {
			return err
		}
		defer qr.Close()
		for qr.Next() {
			var id uuid.UUID
			if err := qr.Scan(&id); err != nil {
				return err
			}
			unmatched[id] = true
		}
		if err := qr.Err(); err != nil {
			return err
		}
		kept := added[:0]
		for _, a := range added {
			if unmatched[a.ID] {
				kept = append(kept, a)
			}
		}
		added = kept
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: discovered assets: %w", err)
	}
	return added, nil
}

// DiscoveredFilter narrows ListDiscovered.
type DiscoveredFilter struct {
	// Unmanaged: only machines matching no enrolled device and not
	// dismissed.
	Unmanaged bool
	Source    string
	State     string
	Limit     int
}

// ListDiscovered lists stored rows with their live match, newest first.
func (db *DB) ListDiscovered(ctx context.Context, tenantID uuid.UUID, f DiscoveredFilter) ([]DiscoveredAsset, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 5000
	}
	var out []DiscoveredAsset
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select a.id, a.source, a.source_ref, a.hostname, a.host_key, a.os, a.ip_address, a.mac_address,
			       a.department, a.location, a.first_seen_at, a.last_seen_at, a.state, a.state_reason, a.state_at,
			       m.id
			from discovered_assets a
			left join lateral (
			    select d.id from devices d
			    where d.tenant_id = a.tenant_id and d.retired_at is null and a.host_key <> ''
			      and lower(split_part(d.hostname, '.', 1)) = a.host_key
			    order by d.last_seen_at desc nulls last limit 1) m on true
			where ($1::text = '' or a.source = $1)
			  and ($2::text = '' or a.state = $2)
			  and (not $3 or (m.id is null and a.state <> 'dismissed'))
			order by a.first_seen_at desc, a.hostname
			limit $4`, f.Source, f.State, f.Unmanaged, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a DiscoveredAsset
			if err := rows.Scan(&a.ID, &a.Source, &a.SourceRef, &a.Hostname, &a.HostKey, &a.OS, &a.IPAddress,
				&a.MACAddress, &a.Department, &a.Location, &a.FirstSeenAt, &a.LastSeenAt, &a.State,
				&a.StateReason, &a.StateAt, &a.MatchedDevice); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ErrAssetNotFound is a discovered-asset id this tenant does not have.
var ErrAssetNotFound = errors.New("store: discovered asset not found")

// SetDiscoveredState records a decision about a machine with no agent. It
// applies to every row naming the same machine (same host key), so the
// directory and the DHCP server do not each need dismissing.
func (db *DB) SetDiscoveredState(ctx context.Context, tenantID, assetID uuid.UUID, state, reason string, by *uuid.UUID, now time.Time) (int64, error) {
	switch state {
	case AssetNew, AssetDeployRequested, AssetDismissed:
	default:
		return 0, fmt.Errorf("store: unknown asset state %q", state)
	}
	reason = strings.TrimSpace(reason)
	if state == AssetDismissed && reason == "" {
		return 0, errors.New("store: a reason is required to dismiss a machine")
	}
	if len(reason) > 500 {
		return 0, errors.New("store: the reason is longer than 500 characters")
	}
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var key string
		if err := tx.QueryRow(ctx, `select host_key from discovered_assets where id = $1`, assetID).Scan(&key); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAssetNotFound
			}
			return err
		}
		tag, err := tx.Exec(ctx, `
			update discovered_assets set state = $3, state_reason = $4, state_by = $5, state_at = $6
			where tenant_id = $1 and (id = $2 or ($7 <> '' and host_key = $7))`,
			tenantID, assetID, state, reason, by, now, key)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// EstateDevice is one machine in the estate, enrolled or not, for the
// coverage figures (PRD 33).
type EstateDevice struct {
	Key        string
	Enrolled   bool
	DeviceID   *uuid.UUID
	OS         string
	Department string
	Location   string
	State      string
}

// Estate is every machine the workspace knows of: each live enrolled device
// (with the department and location a source gave its host, or its group and
// site), and each discovered machine matching none that is not dismissed --
// one per host, however many sources name it.
func (db *DB) Estate(ctx context.Context, tenantID uuid.UUID) ([]EstateDevice, error) {
	var out []EstateDevice
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with enrolled as (
			    select d.id, lower(split_part(d.hostname, '.', 1)) as key, d.os,
			           coalesce(g.name, '') as grp,
			           coalesce((select pe.site from patch_endpoints pe
			                     where pe.tenant_id = d.tenant_id and pe.endpoint_id = d.id::text limit 1), '') as site
			    from devices d left join device_groups g on g.id = d.device_group_id
			    where d.tenant_id = $1 and d.retired_at is null and d.uninstalled_at is null
			), facts as (
			    select host_key, max(nullif(department, '')) as department, max(nullif(location, '')) as location,
			           max(nullif(os, '')) as os,
			           bool_or(state = 'dismissed') as dismissed,
			           bool_or(state = 'deploy_requested') as requested
			    from discovered_assets where tenant_id = $1 and host_key <> ''
			    group by host_key
			)
			select e.id::text, true, e.id, e.os,
			       coalesce(f.department, e.grp, ''), coalesce(f.location, nullif(e.site, ''), ''), ''
			from enrolled e left join facts f on f.host_key = e.key
			union all
			select f.host_key, false, null, coalesce(f.os, ''), coalesce(f.department, ''), coalesce(f.location, ''),
			       case when f.requested then 'deploy_requested' else 'new' end
			from facts f
			where not f.dismissed and not exists (select 1 from enrolled e where e.key = f.host_key)
			union all
			select 'mac:' || m.mac_address, false, null, m.os, m.department, m.location, m.state
			from (select distinct on (a.mac_address) a.mac_address, a.os, a.department, a.location, a.state
			      from discovered_assets a
			      where a.tenant_id = $1 and a.host_key = '' and a.mac_address <> '' and a.state <> 'dismissed'
			      order by a.mac_address, a.last_seen_at desc) m`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e EstateDevice
			if err := rows.Scan(&e.Key, &e.Enrolled, &e.DeviceID, &e.OS, &e.Department, &e.Location, &e.State); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// PurgeStaleDiscovered removes a source's machines nobody has reported since
// before cutoff (a neighbour gone from every observer's network).
func (db *DB) PurgeStaleDiscovered(ctx context.Context, tenantID uuid.UUID, source string, cutoff time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `delete from discovered_assets where tenant_id = $1 and source = $2 and last_seen_at < $3`,
			tenantID, source, cutoff)
		return err
	})
}
