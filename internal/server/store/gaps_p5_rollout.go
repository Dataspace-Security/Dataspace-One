package store

// Rollout history, per-device rollout detail and per-ring gate settings
// (gaps GA27, GA28, GA29; migrations 0181, 0182).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RolloutMove is one move of one rollout, as 0181's trigger recorded it.
type RolloutMove struct {
	ID            uuid.UUID `json:"id"`
	RolloutID     uuid.UUID `json:"rollout_id"`
	BundleVersion int64     `json:"bundle_version"`
	// Kind is publish, rollback, restore, promote, complete, hold, halt,
	// pause or resume (0279).
	Kind     string `json:"kind"`
	FromRing *int16 `json:"from_ring,omitempty"`
	ToRing   int16  `json:"to_ring"`
	Devices  int    `json:"devices"`
	// ActorEmail is empty for a move nobody made by hand: the promoter
	// widening a ring that passed its gate, the impact gate holding one, or
	// the health check halting one.
	ActorEmail        string    `json:"actor_email"`
	Automatic         bool      `json:"automatic"`
	Note              string    `json:"note"`
	RolledBackVersion *int64    `json:"rolled_back_version,omitempty"`
	At                time.Time `json:"at"`
	// RolloutStatus is the rollout's status now (RolloutStatusStopped for a
	// superseded one no newer bundle has overtaken), and Latest is whether
	// this is the newest move of its rollout, so the console can say whether
	// the move is still being checked, done, stopped, replaced or rolled back.
	RolloutStatus string `json:"rollout_status"`
	Latest        bool   `json:"latest"`
}

// RolloutMoves returns the tenant's rollout moves, newest first, a page at a
// time, and how many there are in all.
func (db *DB) RolloutMoves(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]RolloutMove, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}
	out := []RolloutMove{}
	var total int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select count(*) from rollout_moves`).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select m.id, m.rollout_id, m.bundle_version, m.kind, m.from_ring, m.to_ring, m.devices,
			       m.actor_email, m.actor_id is null and m.actor_email = '', m.note,
			       m.rolled_back_version, m.at, `+rolloutStatusExpr("r", "b")+`,
			       not exists (select 1 from rollout_moves n
			                   where n.rollout_id = m.rollout_id and n.tenant_id = m.tenant_id
			                     and (n.at, n.id) > (m.at, m.id))
			from rollout_moves m
			join policy_rollouts r on r.id = m.rollout_id
			join policy_bundles b on b.id = r.bundle_id
			order by m.at desc, m.id desc
			limit $1 offset $2`, limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var mv RolloutMove
			if err := rows.Scan(&mv.ID, &mv.RolloutID, &mv.BundleVersion, &mv.Kind, &mv.FromRing,
				&mv.ToRing, &mv.Devices, &mv.ActorEmail, &mv.Automatic, &mv.Note,
				&mv.RolledBackVersion, &mv.At, &mv.RolloutStatus, &mv.Latest); err != nil {
				return err
			}
			out = append(out, mv)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: rollout moves: %w", err)
	}
	return out, total, nil
}

// RolloutDevice is one device of a rollout's scope as the rollout page shows
// it: where it is, which bundle it runs and since when, and whether the
// bundle loaded cleanly.
type RolloutDevice struct {
	ID            uuid.UUID  `json:"id"`
	Hostname      string     `json:"hostname"`
	OS            string     `json:"os"`
	Ring          int16      `json:"ring"`
	BundleVersion int64      `json:"bundle_version"`
	OnVersion     bool       `json:"on_version"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	// Since is when the device started reporting the bundle version it runs
	// now (devices.bundle_version_since, 0181). Null when not known.
	Since *time.Time `json:"since,omitempty"`
	// PoliciesLoaded: on the rollout's bundle and it refused nothing the
	// bundle carries -- neither the content pack nor any custom detector.
	PoliciesLoaded bool `json:"policies_loaded"`
	// EventsSincePublish is events this device reported on the rollout's
	// bundle version (or later) since the rollout started.
	EventsSincePublish int `json:"events_since_publish"`
}

// RolloutDevices lists every device in a rollout's scope, ring by ring.
func (db *DB) RolloutDevices(ctx context.Context, tenantID uuid.UUID, r Rollout) ([]RolloutDevice, error) {
	out := []RolloutDevice{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, d.os, d.rollout_ring, d.bundle_version,
			       d.bundle_version >= $1, d.last_seen_at, d.bundle_version_since,
			       d.bundle_version >= $1 and not d.health_content_rejected
			         and d.health_custom_rejected = '{}'::jsonb,
			       (select count(*) from events e
			        where e.device_id = d.id and e.bundle_version >= $1
			          and e.occurred_at >= $2)::integer
			from devices d
			where d.quarantined_at is null and d.retired_at is null
			  and `+InRolloutScope("d", "$3")+`
			order by d.rollout_ring, d.hostname`, r.BundleVersion, r.StartedAt, r.DeviceGroupID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d RolloutDevice
			if err := rows.Scan(&d.ID, &d.Hostname, &d.OS, &d.Ring, &d.BundleVersion, &d.OnVersion,
				&d.LastSeenAt, &d.Since, &d.PoliciesLoaded, &d.EventsSincePublish); err != nil {
				return err
			}
			if !d.OnVersion {
				// The time on an older bundle is not a fact about this one.
				d.Since = nil
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: rollout devices: %w", err)
	}
	return out, nil
}

// Gate modes.
const (
	GateAuto   = "auto"
	GateManual = "manual"
)

// Bounds of a gate's soak, the same as 0182's CHECK.
const (
	MinGateSoakSeconds = 1800
	MaxGateSoakSeconds = 14 * 24 * 3600
)

// ErrGateRing is a gate setting for a ring that has no gate after it.
var ErrGateRing = errors.New("store: only the pilot, canary, early and broad rings have a gate after them")

// RingGate is the gate a rollout passes to leave one ring.
type RingGate struct {
	Ring        int16      `json:"ring"`
	Mode        string     `json:"mode"`
	SoakSeconds *int       `json:"soak_seconds,omitempty"`
	Set         bool       `json:"set"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
}

// RingGates returns the gate after every ring but the last, with the
// default (automatic, the rollout's own soak) for one never set.
func (db *DB) RingGates(ctx context.Context, tenantID uuid.UUID) ([]RingGate, error) {
	out := make([]RingGate, MaxRing)
	for i := range out {
		out[i] = RingGate{Ring: int16(i), Mode: GateAuto}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select ring, mode, soak_seconds, updated_at from rollout_ring_gates`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g RingGate
			var at time.Time
			if err := rows.Scan(&g.Ring, &g.Mode, &g.SoakSeconds, &at); err != nil {
				return err
			}
			if g.Ring >= 0 && int(g.Ring) < len(out) {
				g.Set = true
				g.UpdatedAt = &at
				out[g.Ring] = g
			}
		}
		return rows.Err()
	})
	return out, err
}

// RingGateFor returns the gate after one ring; the default when unset or
// when the ring has no gate after it.
func (db *DB) RingGateFor(ctx context.Context, tenantID uuid.UUID, ring int16) (RingGate, error) {
	g := RingGate{Ring: ring, Mode: GateAuto}
	if ring < 0 || ring >= MaxRing {
		return g, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `select mode, soak_seconds, updated_at from rollout_ring_gates where ring = $1`,
			ring).Scan(&g.Mode, &g.SoakSeconds, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		g.Set = true
		g.UpdatedAt = &at
		return nil
	})
	return g, err
}

// SetRingGate stores the gate after one ring.
func (db *DB) SetRingGate(ctx context.Context, tenantID uuid.UUID, g RingGate, by *uuid.UUID) error {
	if g.Ring < 0 || g.Ring >= MaxRing {
		return ErrGateRing
	}
	if g.Mode != GateAuto && g.Mode != GateManual {
		return fmt.Errorf("store: gate mode %q", g.Mode)
	}
	if s := g.SoakSeconds; s != nil && (*s < MinGateSoakSeconds || *s > MaxGateSoakSeconds) {
		return fmt.Errorf("store: gate soak %d seconds is out of range", *s)
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into rollout_ring_gates (tenant_id, ring, mode, soak_seconds, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, now())
			on conflict (tenant_id, ring) do update
			set mode = excluded.mode, soak_seconds = excluded.soak_seconds,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, g.Ring, g.Mode, g.SoakSeconds, by)
		return err
	})
}
