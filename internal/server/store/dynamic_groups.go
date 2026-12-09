package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"time"

	"github.com/dataspace-security/dssone/internal/server/dyngroups"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Dynamic device groups (0571). See the migration for the membership model:
// one group per device, in devices.device_group_id; a device placed in a
// static group stays there; every other device goes to the first dynamic
// group, by priority, whose rule it matches.

// Group kinds.
const (
	GroupStatic  = "static"
	GroupDynamic = "dynamic"
)

var (
	// ErrGroupIsDynamic: a device cannot be put into a dynamic group by
	// hand; its rule decides.
	ErrGroupIsDynamic = errors.New("store: membership of a dynamic group is decided by its rule")
	// ErrGroupNotDynamic: only a dynamic group has a rule.
	ErrGroupNotDynamic = errors.New("store: that group is not dynamic")
)

// MaxDynamicGroups bounds a tenant's dynamic groups: every one is matched
// against every device on each evaluation.
const MaxDynamicGroups = 200

// CreateDynamicGroup makes a dynamic group from a validated rule.
func (db *DB) CreateDynamicGroup(ctx context.Context, tenantID uuid.UUID, name string, rule []byte, priority int) (DeviceGroup, error) {
	g := DeviceGroup{ID: NewID(), TenantID: tenantID, Name: name, Kind: GroupDynamic, Rule: rule, Priority: priority}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `select count(*) from device_groups where kind = 'dynamic'`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxDynamicGroups {
			return fmt.Errorf("store: at most %d dynamic groups", MaxDynamicGroups)
		}
		return tx.QueryRow(ctx, `
			insert into device_groups (id, tenant_id, name, kind, rule, priority) values ($1, $2, $3, 'dynamic', $4, $5)
			returning created_at`, g.ID, tenantID, name, rule, priority).Scan(&g.CreatedAt)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return DeviceGroup{}, ErrDeviceGroupExists
	}
	if err != nil {
		return DeviceGroup{}, fmt.Errorf("store: create dynamic group: %w", err)
	}
	return g, nil
}

// UpdateGroupRule replaces a dynamic group's rule and priority.
func (db *DB) UpdateGroupRule(ctx context.Context, tenantID, id uuid.UUID, rule []byte, priority int) (DeviceGroup, error) {
	var g DeviceGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var kind string
		err := tx.QueryRow(ctx, `select kind from device_groups where id = $1 for update`, id).Scan(&kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceGroupNotFound
		}
		if err != nil {
			return err
		}
		if kind != GroupDynamic {
			return ErrGroupNotDynamic
		}
		return tx.QueryRow(ctx, `update device_groups set rule = $2, priority = $3 where id = $1
			returning id, tenant_id, name, created_at, kind, rule, priority`, id, rule, priority).
			Scan(&g.ID, &g.TenantID, &g.Name, &g.CreatedAt, &g.Kind, &g.Rule, &g.Priority)
	})
	return g, err
}

// deviceFacts is one device as evaluation sees it.
type deviceFacts struct {
	id        uuid.UUID
	group     *uuid.UUID
	source    string
	groupKind string
	facts     dyngroups.Facts
}

// placedByHand: a device in a static group, put there by a person or a
// token. A rule never moves it.
func (d deviceFacts) placedByHand() bool {
	return d.group != nil && d.groupKind == GroupStatic && d.source != GroupDynamic
}

var ringNames = [...]string{"pilot", "canary", "early", "broad", "general"}

// loadFactsTx reads the facts of the tenant's live devices (or one).
func loadFactsTx(ctx context.Context, tx pgx.Tx, only *uuid.UUID, software bool) ([]deviceFacts, error) {
	q := `
		select d.id, d.hostname, d.os, coalesce(d.os_version, ''), coalesce(d.agent_version, ''), d.mode,
		       d.last_seen_at, d.rollout_ring, d.device_group_id, coalesce(d.group_source, ''), coalesce(g.kind, ''),
		       coalesce(t.tag, ''), coalesce(e.site, ''), coalesce(e.criticality, ''), coalesce(e.hardware, '{}'),
		       coalesce(a.gaps, '{}'), coalesce(da.department, ''), coalesce(da.location, '')
		from devices d
		  left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
		  left join device_remote_tags t on t.tenant_id = d.tenant_id and t.device_id = d.id
		  left join patch_endpoints e on e.tenant_id = d.tenant_id and e.endpoint_id = d.id::text
		  left join device_coverage_alerts a on a.tenant_id = d.tenant_id and a.device_id = d.id
		  left join lateral (
		      select x.department, x.location from discovered_assets x
		      where x.tenant_id = d.tenant_id and x.host_key = lower(split_part(d.hostname, '.', 1))
		        and (x.department <> '' or x.location <> '')
		      order by x.last_seen_at desc limit 1) da on true
		where d.retired_at is null and d.uninstalled_at is null and ($1::uuid is null or d.id = $1)`
	rows, err := tx.Query(ctx, q, only)
	if err != nil {
		return nil, err
	}
	var out []deviceFacts
	index := map[uuid.UUID]int{}
	for rows.Next() {
		var d deviceFacts
		var ring int16
		var hw []byte
		f := &d.facts
		if err := rows.Scan(&d.id, &f.Hostname, &f.OS, &f.OSVersion, &f.AgentVersion, &f.Mode, &f.LastSeen, &ring,
			&d.group, &d.source, &d.groupKind, &f.Tag, &f.Site, &f.Criticality, &hw, &f.Gaps, &f.Department, &f.Location); err != nil {
			rows.Close()
			return nil, err
		}
		if ring >= 0 && int(ring) < len(ringNames) {
			f.Ring = ringNames[ring]
		}
		var h struct {
			Manufacturer string `json:"manufacturer"`
			Model        string `json:"model"`
			CPUCores     int    `json:"cpu_cores"`
			MemoryBytes  int64  `json:"memory_bytes"`
		}
		if json.Unmarshal(hw, &h) == nil {
			f.Manufacturer, f.Model, f.CPUCores = h.Manufacturer, h.Model, float64(h.CPUCores)
			f.MemoryGB = float64(h.MemoryBytes) / (1 << 30)
		}
		if f.Location != "" && f.Site == "" {
			f.Site = f.Location
		}
		index[d.id] = len(out)
		out = append(out, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if software {
		rows, err := tx.Query(ctx, `select device_id, lower(name) from device_software where ($1::uuid is null or device_id = $1)`, only)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var name string
			if err := rows.Scan(&id, &name); err != nil {
				return nil, err
			}
			if i, ok := index[id]; ok {
				out[i].facts.Software = append(out[i].facts.Software, name)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type compiledGroup struct {
	id   uuid.UUID
	name string
	rule dyngroups.Rule
}

func dynamicGroupsTx(ctx context.Context, tx pgx.Tx) ([]compiledGroup, bool, error) {
	rows, err := tx.Query(ctx, `select id, name, rule from device_groups where kind = 'dynamic'
		order by priority, created_at, id`)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []compiledGroup
	software := false
	for rows.Next() {
		var g compiledGroup
		var raw []byte
		if err := rows.Scan(&g.id, &g.name, &raw); err != nil {
			return nil, false, err
		}
		r, err := dyngroups.Parse(raw)
		if err != nil {
			continue // stored rules were validated; one that no longer parses selects nobody
		}
		g.rule = r
		software = software || r.NeedsSoftware()
		out = append(out, g)
	}
	return out, software, rows.Err()
}

// GroupPreview is what a rule would select now.
type GroupPreview struct {
	// Matching is how many live devices the rule matches.
	Matching int `json:"matching"`
	// Pinned of those are in a static group by hand and would stay there.
	Pinned int `json:"pinned"`
	// Sample is up to 20 matching hostnames.
	Sample []string `json:"sample"`
}

// PreviewGroupRule evaluates a rule without saving anything, for the
// console's live count.
func (db *DB) PreviewGroupRule(ctx context.Context, tenantID uuid.UUID, rule dyngroups.Rule, now time.Time) (GroupPreview, error) {
	out := GroupPreview{Sample: []string{}}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		devs, err := loadFactsTx(ctx, tx, nil, rule.NeedsSoftware())
		if err != nil {
			return err
		}
		for _, d := range devs {
			if !rule.Matches(d.facts, now) {
				continue
			}
			out.Matching++
			if d.placedByHand() {
				out.Pinned++
			}
			if len(out.Sample) < 20 {
				out.Sample = append(out.Sample, d.facts.Hostname)
			}
		}
		sort.Strings(out.Sample)
		return nil
	})
	return out, err
}

// GroupMove is one device a rule moved.
type GroupMove struct {
	DeviceID uuid.UUID
	From, To *uuid.UUID
}

// EvaluateDynamicGroups places the tenant's devices (or one device) into
// their dynamic groups and returns the moves. Patch rings read a device's
// group by name from patch_endpoints.groups, so that is kept in step here
// rather than at the device's next sync.
func (db *DB) EvaluateDynamicGroups(ctx context.Context, tenantID uuid.UUID, only *uuid.UUID, now time.Time) ([]GroupMove, error) {
	var moves []GroupMove
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		groups, software, err := dynamicGroupsTx(ctx, tx)
		if err != nil {
			return err
		}
		devs, err := loadFactsTx(ctx, tx, only, software)
		if err != nil {
			return err
		}
		names := map[uuid.UUID]string{}
		for _, g := range groups {
			names[g.id] = g.name
		}
		for _, d := range devs {
			if d.placedByHand() {
				continue
			}
			var target *uuid.UUID
			for _, g := range groups {
				if g.rule.Matches(d.facts, now) {
					id := g.id
					target = &id
					break
				}
			}
			if (target == nil && d.group == nil) || (target != nil && d.group != nil && *target == *d.group) {
				continue
			}
			if _, err := tx.Exec(ctx, `update devices set device_group_id = $2,
				group_source = case when $2::uuid is null then null else 'dynamic' end where id = $1`, d.id, target); err != nil {
				return err
			}
			groupsJSON := "[]"
			if target != nil {
				b, _ := json.Marshal([]string{names[*target]})
				groupsJSON = string(b)
			}
			if _, err := tx.Exec(ctx, `update patch_endpoints set groups = $2 where endpoint_id = $1`, d.id.String(), groupsJSON); err != nil {
				return err
			}
			moves = append(moves, GroupMove{DeviceID: d.id, From: d.group, To: target})
		}
		if only == nil {
			_, err = tx.Exec(ctx, `update device_groups set evaluated_at = $1 where kind = 'dynamic'`, now)
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: evaluate dynamic groups: %w", err)
	}
	return moves, nil
}

// TenantsWithDynamicGroups lists tenants that have at least one, for the
// periodic evaluation.
func (db *DB) TenantsWithDynamicGroups(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct tenant_id from device_groups where kind = 'dynamic'`)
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
