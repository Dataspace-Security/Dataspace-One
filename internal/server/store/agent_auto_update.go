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

// Automatic agent updates (0634): the workspace setting that starts an agent
// update by itself when a newer release is published, each device's own
// choice (follow the workspace, always automatic, hold), and the one-device
// offers behind "Update now" and an always-automatic device.

// Device agent update modes (devices.agent_update_mode).
const (
	DeviceUpdateFollow = "follow"
	DeviceUpdateAuto   = "auto"
	DeviceUpdateHold   = "hold"
)

// ValidDeviceUpdateMode reports whether m is a device agent update mode.
func ValidDeviceUpdateMode(m string) bool {
	return m == DeviceUpdateFollow || m == DeviceUpdateAuto || m == DeviceUpdateHold
}

// AgentAutoUpdate is the workspace's "Automatic agent updates" setting. A
// workspace with no row has it on (0634 gave every workspace that existed
// then a row saying off).
type AgentAutoUpdate struct {
	Enabled   bool       `json:"enabled"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// GetAgentAutoUpdate reads the setting.
func (db *DB) GetAgentAutoUpdate(ctx context.Context, tenantID uuid.UUID) (AgentAutoUpdate, error) {
	s := AgentAutoUpdate{Enabled: true}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `select enabled, updated_by, updated_at from tenant_agent_auto_update`).
			Scan(&s.Enabled, &s.UpdatedBy, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		s.UpdatedAt = &at
		return err
	})
	return s, err
}

// SetAgentAutoUpdate records the setting and returns what it was before.
func (db *DB) SetAgentAutoUpdate(ctx context.Context, tenantID uuid.UUID, enabled bool, by string) (bool, error) {
	before := true
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select enabled from tenant_agent_auto_update`).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(ctx, `
			insert into tenant_agent_auto_update (tenant_id, enabled, updated_by) values ($1, $2, $3)
			on conflict (tenant_id) do update set enabled = $2, updated_by = $3, updated_at = now()`,
			tenantID, enabled, by)
		return err
	})
	return before, err
}

// AutoUpdateTenant is a workspace the automatic updater looks at: Workspace
// when its setting is on, AutoDevices when any active device is set to
// always automatic.
type AutoUpdateTenant struct {
	TenantID    uuid.UUID
	Workspace   bool
	AutoDevices bool
}

// AgentAutoUpdateTenants lists every live workspace with automatic updates
// on, or with a device set to always automatic. System-scoped, for the
// updater's loop.
func (db *DB) AgentAutoUpdateTenants(ctx context.Context) ([]AutoUpdateTenant, error) {
	var out []AutoUpdateTenant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.id, coalesce(a.enabled, true),
			       exists (select 1 from devices d
			               where d.tenant_id = t.id and d.agent_update_mode = 'auto'
			                 and d.retired_at is null and d.quarantined_at is null)
			from tenants t
			left join tenant_agent_auto_update a on a.tenant_id = t.id
			where t.deleted_at is null`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t AutoUpdateTenant
			if err := rows.Scan(&t.TenantID, &t.Workspace, &t.AutoDevices); err != nil {
				return err
			}
			if t.Workspace || t.AutoDevices {
				out = append(out, t)
			}
		}
		return rows.Err()
	})
	return out, err
}

// AgentVersionHistory is what a tenant's rollouts say about one version:
// Started when any update or rollback was made with it, Bad when one of
// them was halted or rolled back (an automatic update never offers it
// again).
type AgentVersionHistory struct {
	Started bool
	Bad     bool
}

// AgentVersionHistoryOf reads it.
func (db *DB) AgentVersionHistoryOf(ctx context.Context, tenantID uuid.UUID, version string) (AgentVersionHistory, error) {
	var h AgentVersionHistory
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) > 0, count(*) filter (where status in ('halted', 'rolled_back')) > 0
			from agent_update_rollouts where version = $1`, version).Scan(&h.Started, &h.Bad)
	})
	return h, err
}

// SetDeviceAgentUpdateMode records a device's own choice. pgx.ErrNoRows for
// a device that is not the tenant's.
func (db *DB) SetDeviceAgentUpdateMode(ctx context.Context, tenantID, deviceID uuid.UUID, mode string) (string, error) {
	if !ValidDeviceUpdateMode(mode) {
		return "", fmt.Errorf("store: %q is not an agent update mode", mode)
	}
	var before string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select agent_update_mode from devices where id = $1 for update`, deviceID).
			Scan(&before); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update devices set agent_update_mode = $2 where id = $1`, deviceID, mode)
		return err
	})
	return before, err
}

// DeviceAgentUpdateOffer is an update offered to one device (0634).
type DeviceAgentUpdateOffer struct {
	TenantID   uuid.UUID         `json:"-"`
	DeviceID   uuid.UUID         `json:"device_id"`
	Version    string            `json:"version"`
	Seq        int64             `json:"seq"`
	Files      map[string]string `json:"-"`
	Descriptor []byte            `json:"-"`
	Signature  []byte            `json:"-"`
	// Reason is "now" (Update now) or "auto" (an always-automatic device).
	Reason    string     `json:"reason"`
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// PutDeviceAgentUpdateOffer records a one-device offer, replacing the one
// before. Inside a transaction the caller holds, so the offer and its audit
// row land together.
func (db *DB) PutDeviceAgentUpdateOfferTx(ctx context.Context, tx pgx.Tx, o DeviceAgentUpdateOffer) error {
	files, err := json.Marshal(o.Files)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		insert into device_agent_update_offers
		  (tenant_id, device_id, version, seq, files, descriptor, signature, reason, created_by)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		on conflict (tenant_id, device_id) do update set
		  version = $3, seq = $4, files = $5, descriptor = $6, signature = $7, reason = $8,
		  created_by = $9, created_at = now()`,
		o.TenantID, o.DeviceID, o.Version, o.Seq, files, o.Descriptor, o.Signature, o.Reason, o.CreatedBy)
	return err
}

// PutDeviceAgentUpdateOffer is the one-transaction form.
func (db *DB) PutDeviceAgentUpdateOffer(ctx context.Context, o DeviceAgentUpdateOffer) error {
	return db.InTenant(ctx, o.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.PutDeviceAgentUpdateOfferTx(ctx, tx, o)
	})
}

// AutoDevicesBehind lists a tenant's active always-automatic devices that do
// not run version and have no offer of it yet: the devices an automatic
// update offers version to one by one.
func (db *DB) AutoDevicesBehind(ctx context.Context, tenantID uuid.UUID, version string) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id from devices d
			where d.agent_update_mode = 'auto' and d.retired_at is null and d.quarantined_at is null
			  and coalesce(d.agent_version, '') <> $1
			  and not exists (select 1 from device_agent_update_offers o
			                  where o.device_id = d.id and o.version = $1)
			order by d.id`, version)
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
