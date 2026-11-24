package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Device-control rules are ordinary policies whose document carries the rule
// they were written as (policy.PolicyDocument.DeviceControl); see
// internal/policy/devicecontrol.go for why. These are the few reads and the
// one write that treat them as a list of their own.

// DeviceGroupMembers returns the device ids in each of the named groups,
// keyed by group id. A group that does not exist, or has no devices, is
// absent -- what the compiler expands to "no device". Ids that are not
// UUIDs are skipped: they can name no group.
func (db *DB) DeviceGroupMembers(ctx context.Context, tenantID uuid.UUID, groupIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	var ids []uuid.UUID
	for _, g := range groupIDs {
		if id, err := uuid.Parse(g); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select device_group_id, id from devices
			where device_group_id = any($1)
			order by device_group_id, id`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var group, device uuid.UUID
			if err := rows.Scan(&group, &device); err != nil {
				return err
			}
			out[group.String()] = append(out[group.String()], device.String())
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: device group members: %w", err)
	}
	return out, nil
}

// ExistingDeviceGroups reports which of the given ids name one of this
// tenant's device groups. Row-level security makes another tenant's group
// invisible, so naming one reads exactly like naming none.
func (db *DB) ExistingDeviceGroups(ctx context.Context, tenantID uuid.UUID, groupIDs []string) (map[string]bool, error) {
	out := map[string]bool{}
	var ids []uuid.UUID
	for _, g := range groupIDs {
		if id, err := uuid.Parse(g); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id from device_groups where id = any($1)`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out[id.String()] = true
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: device groups: %w", err)
	}
	return out, nil
}

// DeviceControlRule is one device-control rule as the console lists it.
type DeviceControlRule struct {
	PolicyID  uuid.UUID         `json:"policy_id"`
	Name      string            `json:"name"`
	Enabled   bool              `json:"enabled"`
	Stage     string            `json:"stage"`
	EvalOrder int               `json:"eval_order"`
	Version   int               `json:"version"`
	Rule      policy.DeviceRule `json:"rule"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ListDeviceControlRules returns the tenant's device-control rules, enabled
// or not, in the order they are evaluated (eval_order, then id -- the
// evaluator's own tie-break).
func (db *DB) ListDeviceControlRules(ctx context.Context, tenantID uuid.UUID) ([]DeviceControlRule, error) {
	var out []DeviceControlRule
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select p.id, p.name, p.enabled, p.stage, p.eval_order, p.current_version,
			       pv.document -> 'device_control', p.updated_at
			from policies p
			join policy_versions pv
			  on pv.policy_id = p.id and pv.version = p.current_version
			where pv.document ? 'device_control'
			  and jsonb_typeof(pv.document -> 'device_control') = 'object'
			order by p.eval_order, p.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				r   DeviceControlRule
				raw json.RawMessage
			)
			if err := rows.Scan(&r.PolicyID, &r.Name, &r.Enabled, &r.Stage, &r.EvalOrder,
				&r.Version, &raw, &r.UpdatedAt); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &r.Rule); err != nil {
				return fmt.Errorf("policy %s: device_control: %w", r.PolicyID, err)
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list device-control rules: %w", err)
	}
	return out, nil
}

// ErrNotDeviceControl is a reorder naming a policy that is not a
// device-control rule, or not this tenant's.
var ErrNotDeviceControl = errors.New("store: not a device-control rule")

// ReorderDeviceControlRules gives the named device-control rules eval_order
// base, base+step, ... in the order given. Metadata only, like a rename:
// the rule's document, and so its version, is unchanged. Every id must be a
// device-control rule of this tenant, or nothing changes.
func (db *DB) ReorderDeviceControlRules(ctx context.Context, tenantID uuid.UUID, ordered []uuid.UUID, base, step int) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `
			select count(*) from policies p
			join policy_versions pv on pv.policy_id = p.id and pv.version = p.current_version
			where p.id = any($1) and jsonb_typeof(pv.document -> 'device_control') = 'object'`,
			ordered).Scan(&n); err != nil {
			return err
		}
		if n != len(ordered) {
			return ErrNotDeviceControl
		}
		for i, id := range ordered {
			if _, err := tx.Exec(ctx, `
				update policies set eval_order = $2, updated_at = now() where id = $1`,
				id, base+i*step); err != nil {
				return err
			}
		}
		return nil
	})
}
