package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Tool connections (0580): EDR, hypervisors and Zabbix, read on a schedule
// by internal/server/integrations. The credential is sealed and never
// leaves this layer in a struct the API serialises.

// ChangeActionEDRResponse is containing a host through an EDR (isolate,
// contain, disconnect from network) or releasing it. Always two-person:
// there is no workspace setting that lets one administrator cut a machine
// off the network alone, the way breakglass.activate has none (0131).
const ChangeActionEDRResponse = "edr.response"

// ErrToolConnectionNotFound is a connection this tenant does not have.
var ErrToolConnectionNotFound = errors.New("store: tool connection not found")

// ToolConnection is one connection, without its credential.
type ToolConnection struct {
	TenantID            uuid.UUID       `json:"-"`
	ID                  uuid.UUID       `json:"id"`
	Kind                string          `json:"kind"`
	Name                string          `json:"name"`
	URL                 string          `json:"url"`
	Config              json.RawMessage `json:"config"`
	HasSecret           bool            `json:"has_secret"`
	SecretSealed        []byte          `json:"-"`
	Enabled             bool            `json:"enabled"`
	ActionsEnabled      bool            `json:"actions_enabled"`
	IntervalMinutes     int             `json:"interval_minutes"`
	NextRunAt           time.Time       `json:"next_run_at"`
	Health              string          `json:"health"`
	LastTestAt          *time.Time      `json:"last_test_at,omitempty"`
	LastSyncAt          *time.Time      `json:"last_sync_at,omitempty"`
	LastSuccessAt       *time.Time      `json:"last_success_at,omitempty"`
	LastError           string          `json:"last_error,omitempty"`
	ConsecutiveFailures int             `json:"consecutive_failures"`
	ItemsSeen           int             `json:"items_seen"`
	ItemsMapped         int             `json:"items_mapped"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

const toolConnCols = `id, tenant_id, kind, name, url, config::text, secret_sealed, enabled, actions_enabled,
	interval_minutes, next_run_at, health, last_test_at, last_sync_at, last_success_at, coalesce(last_error, ''),
	consecutive_failures, items_seen, items_mapped, created_at, updated_at`

func scanToolConn(row pgx.Row) (ToolConnection, error) {
	var c ToolConnection
	var cfg string
	if err := row.Scan(&c.ID, &c.TenantID, &c.Kind, &c.Name, &c.URL, &cfg, &c.SecretSealed, &c.Enabled,
		&c.ActionsEnabled, &c.IntervalMinutes, &c.NextRunAt, &c.Health, &c.LastTestAt, &c.LastSyncAt,
		&c.LastSuccessAt, &c.LastError, &c.ConsecutiveFailures, &c.ItemsSeen, &c.ItemsMapped,
		&c.CreatedAt, &c.UpdatedAt); err != nil {
		return ToolConnection{}, err
	}
	c.Config = json.RawMessage(cfg)
	c.HasSecret = len(c.SecretSealed) > 0
	return c, nil
}

// ListToolConnections lists a tenant's connections by name.
func (db *DB) ListToolConnections(ctx context.Context, tenantID uuid.UUID) ([]ToolConnection, error) {
	out := []ToolConnection{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+toolConnCols+` from tool_connections order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanToolConn(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list tool connections: %w", err)
	}
	return out, nil
}

// GetToolConnection reads one connection by name.
func (db *DB) GetToolConnection(ctx context.Context, tenantID uuid.UUID, name string) (ToolConnection, error) {
	var out ToolConnection
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanToolConn(tx.QueryRow(ctx, `select `+toolConnCols+` from tool_connections where name = $1`, name))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ToolConnection{}, ErrToolConnectionNotFound
	}
	if err != nil {
		return ToolConnection{}, fmt.Errorf("store: get tool connection: %w", err)
	}
	return out, nil
}

// PutToolConnection creates or replaces a connection by name. A nil sealed
// secret keeps the stored one; a change of kind drops it, since a
// credential for one vendor is never right for another. Saving resets the
// schedule so the next sync runs now, and the health to pending.
func (db *DB) PutToolConnection(ctx context.Context, c ToolConnection, by uuid.UUID) (ToolConnection, error) {
	var out ToolConnection
	err := db.InTenant(ctx, c.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanToolConn(tx.QueryRow(ctx, `
			insert into tool_connections (id, tenant_id, kind, name, url, config, secret_sealed, enabled,
			    actions_enabled, interval_minutes, created_by)
			values ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11)
			on conflict (tenant_id, name) do update set
			    kind = excluded.kind, url = excluded.url, config = excluded.config,
			    secret_sealed = case
			        when excluded.secret_sealed is not null then excluded.secret_sealed
			        when tool_connections.kind = excluded.kind then tool_connections.secret_sealed
			        else null end,
			    enabled = excluded.enabled, actions_enabled = excluded.actions_enabled,
			    interval_minutes = excluded.interval_minutes,
			    next_run_at = now(), health = 'pending', consecutive_failures = 0, updated_at = now()
			returning `+toolConnCols,
			NewID(), c.TenantID, c.Kind, c.Name, c.URL, string(c.Config), c.SecretSealed, c.Enabled,
			c.ActionsEnabled, c.IntervalMinutes, by))
		return err
	})
	if err != nil {
		return ToolConnection{}, fmt.Errorf("store: put tool connection: %w", err)
	}
	return out, nil
}

// DeleteToolConnection removes a connection and, by cascade, what it read.
func (db *DB) DeleteToolConnection(ctx context.Context, tenantID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from tool_connections where name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrToolConnectionNotFound
		}
		return nil
	})
}

// NoteToolTest records a test's outcome as the connection's health.
func (db *DB) NoteToolTest(ctx context.Context, tenantID, id uuid.UUID, testErr string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tool_connections set last_test_at = now(),
			    health = case when $2 = '' then 'ok' else 'failing' end,
			    last_error = nullif($2, '')
			where id = $1`, id, testErr)
		return err
	})
}

// DueToolConnections claims up to limit enabled connections whose next run
// has come, across every tenant, and pushes their next run out by their
// interval in the same statement: a claimed row is not due again for any
// replica until then. A sync that dies leaves the row to run at its next
// interval, which is the same as a missed tick.
func (db *DB) DueToolConnections(ctx context.Context, holder string, limit int) ([]ToolConnection, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []ToolConnection
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update tool_connections c
			set next_run_at = now() + make_interval(mins => c.interval_minutes),
			    leased_by = $1, leased_until = now() + interval '15 minutes'
			where c.id in (
			    select id from tool_connections
			    where enabled and next_run_at <= now()
			      and (leased_until is null or leased_until < now())
			    order by next_run_at
			    limit $2
			    for update skip locked)
			returning `+toolConnCols, holder, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanToolConn(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: due tool connections: %w", err)
	}
	return out, nil
}

// ToolAsset is one thing a connection read, with the device it matched.
type ToolAsset struct {
	ConnectionID   uuid.UUID       `json:"connection_id"`
	ConnectionName string          `json:"connection_name,omitempty"`
	ConnectionKind string          `json:"connection_kind,omitempty"`
	ExternalID     string          `json:"external_id"`
	AssetKind      string          `json:"asset_kind"`
	Hostname       string          `json:"hostname"`
	Serial         string          `json:"serial,omitempty"`
	MACAddress     string          `json:"mac_address,omitempty"`
	IPAddress      string          `json:"ip_address,omitempty"`
	OS             string          `json:"os,omitempty"`
	State          string          `json:"state,omitempty"`
	Risk           string          `json:"risk,omitempty"`
	OpenAlerts     int             `json:"open_alerts"`
	Details        json.RawMessage `json:"details"`
	DeviceID       *uuid.UUID      `json:"device_id,omitempty"`
	MatchedBy      string          `json:"matched_by,omitempty"`
	SeenAt         time.Time       `json:"seen_at"`
}

// ReplaceToolAssets stores a successful read: the connection's assets are
// replaced by these, each is matched to a device, and the connection's
// health and counts are updated. One transaction, so a reader never sees
// half a read.
//
// Matching, in order of how much each proves: the hardware serial the
// device's agent reported (patch inventory); then a MAC the agent
// reported; then the hostname's first label. A serial or MAC shared by
// two live devices matches neither of them.
func (db *DB) ReplaceToolAssets(ctx context.Context, tenantID, connID uuid.UUID, assets []ToolAsset) (seen, mapped int, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from tool_assets where connection_id = $1`, connID); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, a := range assets {
			details := a.Details
			if len(details) == 0 {
				details = json.RawMessage(`{}`)
			}
			batch.Queue(`
				insert into tool_assets (tenant_id, connection_id, external_id, asset_kind, hostname, serial,
				    mac_address, ip_address, os, state, risk, open_alerts, details)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
				on conflict (tenant_id, connection_id, external_id) do nothing`,
				tenantID, connID, a.ExternalID, a.AssetKind, a.Hostname, a.Serial, a.MACAddress, a.IPAddress,
				a.OS, a.State, a.Risk, a.OpenAlerts, string(details))
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, matchToolAssetsSQL, connID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select count(*), count(device_id) from tool_assets where connection_id = $1`, connID).Scan(&seen, &mapped); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			update tool_connections set last_sync_at = now(), last_success_at = now(), health = 'ok',
			    last_error = null, consecutive_failures = 0, items_seen = $2, items_mapped = $3,
			    leased_by = null, leased_until = null
			where id = $1`, connID, seen, mapped)
		return err
	})
	if err != nil {
		return 0, 0, fmt.Errorf("store: replace tool assets: %w", err)
	}
	return seen, mapped, nil
}

// matchToolAssetsSQL sets device_id and matched_by on one connection's
// assets. Runs in the tenant's transaction, so RLS scopes every table.
const matchToolAssetsSQL = `
with live as (
    select d.id, lower(split_part(d.hostname, '.', 1)) as host_key,
           upper(nullif(trim(e.hardware->>'serial_number'), '')) as serial,
           lower(nullif(trim(e.hardware->>'mac_address'), '')) as mac
    from devices d
    left join patch_endpoints e on e.endpoint_id = d.id::text
    where d.retired_at is null
),
by_serial as (
    select serial, min(id::text)::uuid as id from live where serial is not null
      and serial not in ('', 'SYSTEM SERIAL NUMBER', 'TO BE FILLED BY O.E.M.', 'DEFAULT STRING', '0')
    group by serial having count(*) = 1
),
by_mac as (
    select mac, min(id::text)::uuid as id from live where mac is not null and mac <> '00:00:00:00:00:00'
    group by mac having count(*) = 1
),
by_host as (
    select host_key, min(id::text)::uuid as id from live where host_key <> ''
    group by host_key having count(*) = 1
)
update tool_assets a set
    device_id = coalesce(s.id, m.id, h.id),
    matched_by = case when s.id is not null then 'serial' when m.id is not null then 'mac'
                      when h.id is not null then 'hostname' else '' end
from tool_assets a2
left join by_serial s on a2.serial <> '' and s.serial = upper(trim(a2.serial))
left join by_mac m on a2.mac_address <> '' and m.mac = lower(a2.mac_address)
left join by_host h on a2.hostname <> '' and h.host_key = lower(split_part(a2.hostname, '.', 1))
where a.connection_id = $1 and a2.tenant_id = a.tenant_id and a2.connection_id = a.connection_id
  and a2.external_id = a.external_id and a.asset_kind <> 'hypervisor_host'`

// NoteToolSyncFailure records a failed read; the stored assets stay as
// they were.
func (db *DB) NoteToolSyncFailure(ctx context.Context, tenantID, connID uuid.UUID, msg string) error {
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tool_connections set last_sync_at = now(), health = 'failing', last_error = $2,
			    consecutive_failures = consecutive_failures + 1, leased_by = null, leased_until = null
			where id = $1`, connID, msg)
		return err
	})
}

const toolAssetCols = `a.connection_id, c.name, c.kind, a.external_id, a.asset_kind, a.hostname, a.serial,
	a.mac_address, a.ip_address, a.os, a.state, a.risk, a.open_alerts, a.details::text, a.device_id,
	a.matched_by, a.seen_at`

func scanToolAsset(row pgx.Row) (ToolAsset, error) {
	var a ToolAsset
	var details string
	if err := row.Scan(&a.ConnectionID, &a.ConnectionName, &a.ConnectionKind, &a.ExternalID, &a.AssetKind,
		&a.Hostname, &a.Serial, &a.MACAddress, &a.IPAddress, &a.OS, &a.State, &a.Risk, &a.OpenAlerts,
		&details, &a.DeviceID, &a.MatchedBy, &a.SeenAt); err != nil {
		return ToolAsset{}, err
	}
	a.Details = json.RawMessage(details)
	return a, nil
}

// ToolAssets lists one connection's assets, worst risk first, bounded.
func (db *DB) ToolAssets(ctx context.Context, tenantID, connID uuid.UUID, limit int) ([]ToolAsset, error) {
	return db.toolAssetsWhere(ctx, tenantID, `a.connection_id = $1`, connID, limit)
}

// DeviceToolAssets lists everything any connection knows about a device.
func (db *DB) DeviceToolAssets(ctx context.Context, tenantID, deviceID uuid.UUID) ([]ToolAsset, error) {
	return db.toolAssetsWhere(ctx, tenantID, `a.device_id = $1`, deviceID, 100)
}

func (db *DB) toolAssetsWhere(ctx context.Context, tenantID uuid.UUID, where string, arg any, limit int) ([]ToolAsset, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	out := []ToolAsset{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+toolAssetCols+`
			from tool_assets a join tool_connections c on c.id = a.connection_id
			where `+where+`
			order by case a.risk when 'critical' then 0 when 'high' then 1 when 'medium' then 2
			                     when 'low' then 3 else 4 end, a.open_alerts desc, a.hostname
			limit $2`, arg, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanToolAsset(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: tool assets: %w", err)
	}
	return out, nil
}

// ToolAsset reads one asset of one connection.
func (db *DB) ToolAsset(ctx context.Context, tenantID, connID uuid.UUID, externalID string) (ToolAsset, error) {
	var out ToolAsset
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanToolAsset(tx.QueryRow(ctx, `
			select `+toolAssetCols+`
			from tool_assets a join tool_connections c on c.id = a.connection_id
			where a.connection_id = $1 and a.external_id = $2`, connID, externalID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ToolAsset{}, ErrToolConnectionNotFound
	}
	return out, err
}

// EDRDeviceRisk is the worst risk any enabled EDR connection reports for a
// device, and which vendor kind said so. "" when no EDR knows the device.
// Read once per ingest batch, for the risk score.
func (db *DB) EDRDeviceRisk(ctx context.Context, tenantID, deviceID uuid.UUID) (risk, kind string, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select a.risk, c.kind from tool_assets a join tool_connections c on c.id = a.connection_id
			where a.device_id = $1 and a.asset_kind = 'edr_host' and c.enabled
			  and a.risk in ('low', 'medium', 'high', 'critical')
			order by case a.risk when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end
			limit 1`, deviceID).Scan(&risk, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return risk, kind, err
}

// HyperVGuests reads the Hyper-V VMs agents on Hyper-V hosts reported in
// their inventory (kind hyperv_vm), each with the host it runs on.
func (db *DB) HyperVGuests(ctx context.Context, tenantID uuid.UUID) ([]ToolAsset, error) {
	out := []ToolAsset{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select e.hostname, it->>'id', coalesce(it->>'name', ''), coalesce(it->>'version', ''),
			       coalesce(it->>'mac', ''), coalesce(it->>'serial', '')
			from patch_endpoints e
			join devices d on d.id::text = e.endpoint_id and d.retired_at is null
			cross join lateral jsonb_array_elements(
			    case when jsonb_typeof(e.inventory::jsonb) = 'array' then e.inventory::jsonb else '[]'::jsonb end) it
			where it->>'kind' = 'hyperv_vm' and coalesce(it->>'id', '') <> ''
			limit 50000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var host, id, name, state, mac, serial string
			if err := rows.Scan(&host, &id, &name, &state, &mac, &serial); err != nil {
				return err
			}
			details, _ := json.Marshal(map[string]any{"host": host, "vm_name": name})
			out = append(out, ToolAsset{ExternalID: id, AssetKind: "vm", Hostname: name, State: state,
				MACAddress: mac, Serial: serial, OS: "", Details: details})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: hyper-v guests: %w", err)
	}
	return out, nil
}

// EDRAction is one containment request and what came of it.
type EDRAction struct {
	ID           uuid.UUID  `json:"id"`
	ConnectionID uuid.UUID  `json:"connection_id"`
	ExternalID   string     `json:"external_id"`
	DeviceID     *uuid.UUID `json:"device_id,omitempty"`
	Hostname     string     `json:"hostname"`
	Action       string     `json:"action"`
	Status       string     `json:"status"`
	ApprovalID   *uuid.UUID `json:"approval_id,omitempty"`
	Reason       string     `json:"reason"`
	RequestedBy  *uuid.UUID `json:"requested_by,omitempty"`
	ApprovedBy   *uuid.UUID `json:"approved_by,omitempty"`
	VendorRef    string     `json:"vendor_ref,omitempty"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	DoneAt       *time.Time `json:"done_at,omitempty"`
}

// InsertEDRAction records a pending request.
func (db *DB) InsertEDRAction(ctx context.Context, tenantID uuid.UUID, a EDRAction) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into edr_actions (id, tenant_id, connection_id, external_id, device_id, hostname, action,
			    status, approval_id, reason, requested_by)
			values ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9, $10)`,
			a.ID, tenantID, a.ConnectionID, a.ExternalID, a.DeviceID, a.Hostname, a.Action, a.ApprovalID,
			a.Reason, a.RequestedBy)
		return err
	})
}

// FinishEDRAction records what the vendor answered.
func (db *DB) FinishEDRAction(ctx context.Context, tenantID, id uuid.UUID, status string, approvedBy *uuid.UUID, vendorRef, errMsg string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update edr_actions set status = $2, approved_by = coalesce($3, approved_by), vendor_ref = $4,
			    error = $5, done_at = now()
			where id = $1 and status = 'pending'`, id, status, approvedBy, vendorRef, errMsg)
		return err
	})
}

// ListEDRActions lists a connection's recent requests, newest first.
func (db *DB) ListEDRActions(ctx context.Context, tenantID, connID uuid.UUID) ([]EDRAction, error) {
	out := []EDRAction{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			-- A request the approver denied, or that expired or was
			-- cancelled, never reached the EDR: it reads as denied.
			select e.id, e.connection_id, e.external_id, e.device_id, e.hostname, e.action,
			       case when e.status = 'pending' and ca.status in ('denied', 'expired', 'cancelled')
			            then 'denied' else e.status end,
			       e.approval_id, e.reason, e.requested_by, e.approved_by, e.vendor_ref, e.error,
			       e.created_at, e.done_at
			from edr_actions e
			left join change_approvals ca on ca.id = e.approval_id
			where e.connection_id = $1 order by e.created_at desc limit 100`, connID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a EDRAction
			if err := rows.Scan(&a.ID, &a.ConnectionID, &a.ExternalID, &a.DeviceID, &a.Hostname, &a.Action,
				&a.Status, &a.ApprovalID, &a.Reason, &a.RequestedBy, &a.ApprovedBy, &a.VendorRef, &a.Error,
				&a.CreatedAt, &a.DoneAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// IntegrationHealth is the workspace's health as monitoring reads it: one
// number per item, the keys of the Zabbix template.
func (db *DB) IntegrationHealth(ctx context.Context, tenantID uuid.UUID, staleAfter time.Duration) (map[string]int, error) {
	out := map[string]int{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var total, online, stale, openInc, critInc, siemFail, ticketFail, toolFail, edrHigh int
		if err := tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where last_seen_at >= now() - $1::interval),
			       count(*) filter (where last_seen_at is null or last_seen_at < now() - $1::interval)
			from devices where retired_at is null`, staleAfter.String()).Scan(&total, &online, &stale); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select count(*) filter (where status not in ('resolved', 'closed')),
			       count(*) filter (where status not in ('resolved', 'closed') and severity = 'critical')
			from incidents`).Scan(&openInc, &critInc); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select count(*) from siem_destinations where enabled and coalesce(last_error, '') <> ''
			  and (last_ok_at is null or last_error_at > last_ok_at)`).Scan(&siemFail); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select count(*) from ticketing_destinations where enabled and coalesce(last_sync_error, '') <> ''`).Scan(&ticketFail); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select count(*) from tool_connections where enabled and health = 'failing'`).Scan(&toolFail); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			select count(distinct device_id) from tool_assets
			where device_id is not null and asset_kind = 'edr_host' and risk in ('high', 'critical')`).Scan(&edrHigh); err != nil {
			return err
		}
		out["dssone.devices.total"] = total
		out["dssone.devices.online"] = online
		out["dssone.devices.stale"] = stale
		out["dssone.incidents.open"] = openInc
		out["dssone.incidents.critical"] = critInc
		out["dssone.siem.failing"] = siemFail
		out["dssone.ticketing.failing"] = ticketFail
		out["dssone.integrations.failing"] = toolFail
		out["dssone.edr.high_risk_devices"] = edrHigh
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: integration health: %w", err)
	}
	return out, nil
}
