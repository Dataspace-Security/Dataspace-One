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

// Rings, in the order a bundle travels through them.
const (
	RingInternal = 0 // pilot machines, assigned by hand
	RingCanary   = 1 // ~1% of the fleet
	RingEarly    = 2 // ~10%
	RingBroad    = 3 // ~50%
	RingGeneral  = 4 // everyone
	MaxRing      = RingGeneral
)

// The derived rings' shares of the fleet are cumulative cutoffs on a stable
// hash of the device id: DefaultRingSizes (1, 10, 50%), or a tenant's own
// (0415, ring_sizes.go). A device's position never changes between
// rollouts. That stability is the point: a canary of a hundred randomly
// reshuffled machines tells you nothing, because a clean result may just
// mean this time it missed the ones that break.

// RingFor assigns a device to a ring from its id, with the default sizes.
// A tenant that set its own (0415) uses RingForSizes.
func RingFor(deviceID uuid.UUID) int16 {
	return RingForSizes(deviceID, DefaultRingSizes)
}

var ErrNoRollout = errors.New("store: no rollout for that bundle")

// ErrStaleRollout is the refusal of an advance whose expected ring no longer
// matches the row: another promoter widened it in between the caller's read
// and its advance, and the caller's soak evidence belongs to a ring the row
// no longer holds.
var ErrStaleRollout = errors.New("store: the rollout moved on; its ring no longer matches the one you read")

// ErrRolloutPaused is the refusal of a promote, by hand or by the promoter,
// of a paused rollout (0279): it widens again only after it is resumed.
var ErrRolloutPaused = errors.New("store: the rollout is paused; resume it before promoting it")

// ErrRolloutNotPaused is a resume of a rollout that is not paused.
var ErrRolloutNotPaused = errors.New("store: the rollout is not paused")

// RolloutStatusPaused is a rollout a person paused (0279): it does not widen,
// its soak clock is stopped, and the rings it reached keep its bundle.
const RolloutStatusPaused = "paused"

// activeStatuses are the statuses of a rollout still in progress: moving, or
// paused by a person and waiting to move again. A publish to the same scope
// supersedes either.
const activeStatuses = `('rolling', 'paused')`

// Rollout is one bundle's progress through the rings.
type Rollout struct {
	ID            uuid.UUID `json:"id"`
	TenantID      uuid.UUID `json:"tenant_id"`
	BundleID      uuid.UUID `json:"bundle_id"`
	BundleVersion int64     `json:"bundle_version"`
	// DeviceGroupID is the scope of the bundle being rolled out; absent for
	// the tenant-wide bundle.
	DeviceGroupID *uuid.UUID `json:"device_group_id,omitempty"`
	Ring          int16      `json:"ring"`
	Status        string     `json:"status"`
	HaltReason    *string    `json:"halt_reason,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	RingEnteredAt time.Time  `json:"ring_entered_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	AutoPromote   bool       `json:"auto_promote"`
	// Speed is how the rollout was asked to move: standard, cautious or
	// emergency (0094). SoakSeconds overrides the default soak; nil means
	// the default.
	Speed       string `json:"speed"`
	SoakSeconds *int   `json:"soak_seconds,omitempty"`
	// HeldAt and HeldReason are set when the impact gate stopped the
	// rollout from widening and is waiting for a person. Cleared when it
	// widens.
	HeldAt     *time.Time `json:"held_at,omitempty"`
	HeldReason *string    `json:"held_reason,omitempty"`
	// PausedAt and PauseReason are set while a person has the rollout
	// paused (0279). PausedSeconds is the paused time already spent in the
	// current ring, which its soak does not count (SoakElapsed).
	PausedAt      *time.Time `json:"paused_at,omitempty"`
	PauseReason   *string    `json:"pause_reason,omitempty"`
	PausedSeconds int        `json:"paused_seconds"`
}

// SoakElapsed is how long the rollout's current ring has soaked at now: the
// time since it entered the ring, less every paused stretch. While paused
// the clock stands still at the moment the pause began.
func (r Rollout) SoakElapsed(now time.Time) time.Duration {
	end := now
	if r.PausedAt != nil {
		end = *r.PausedAt
	}
	d := end.Sub(r.RingEnteredAt) - time.Duration(r.PausedSeconds)*time.Second
	if d < 0 {
		return 0
	}
	return d
}

// RolloutOptions are how a new rollout moves. The zero value is today's
// standard rollout except for AutoPromote, which callers state explicitly.
type RolloutOptions struct {
	AutoPromote bool
	// Speed is one of standard, cautious, emergency; empty is standard.
	Speed       string
	SoakSeconds *int
	// RolledBack, when set, is the rollout this one rolls back; it is closed
	// as rolled_back in the same transaction.
	RolledBack *uuid.UUID
	// CarryRing starts the new rollout at the ring the rollout it replaces
	// had reached, instead of at the pilot ring (v2 release model, plan item
	// 7). With nothing to replace it starts at the pilot ring as usual. It
	// still soaks and gates from there, and never applies to an emergency
	// publish or a rollback, which have their own rules.
	CarryRing bool
}

// CreateRollout starts a bundle at the internal ring.
//
// Every publish starts here. There is no path that puts a bundle in front of a
// whole fleet in one step, which is the entire requirement in ADR-0004 §3.
//
// It also closes, as superseded, any rollout still in progress for the same
// scope (tenant-wide, or the same device group). The new bundle carries every
// rule the old one did, so the old one has nothing left to deliver -- and left
// rolling it kept widening on its own clock where neither the console nor the
// Halt button could reach it. See migration 0060. A paused rollout is
// superseded the same way (0279).
func (db *DB) CreateRollout(ctx context.Context, tenantID, bundleID uuid.UUID, autoPromote bool) (Rollout, error) {
	return db.CreateRolloutWith(ctx, tenantID, bundleID, RolloutOptions{AutoPromote: autoPromote})
}

// CreateRolloutWith is CreateRollout with a speed, a soak and, for a
// rollback, the rollout being rolled back.
func (db *DB) CreateRolloutWith(ctx context.Context, tenantID, bundleID uuid.UUID, opt RolloutOptions) (Rollout, error) {
	speed := opt.Speed
	if speed == "" {
		speed = "standard"
	}
	rolledBack := opt.RolledBack
	r := Rollout{
		ID: NewID(), TenantID: tenantID, BundleID: bundleID,
		Ring: RingInternal, Status: "rolling", AutoPromote: opt.AutoPromote,
		Speed: speed, SoakSeconds: opt.SoakSeconds,
	}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if rolledBack != nil {
			// Before the supersede below, which would otherwise close a
			// still-rolling bad bundle as merely "superseded". A complete
			// rollout is closed too: rolling back a bundle every ring
			// already has is still a rollback, and 0181's history records
			// it as one only when it sees the rolled-back row here. Devices
			// that took the bad bundle keep it until the rollback reaches
			// their ring (an agent never takes an older version); none that
			// has not is offered it again.
			if _, err := tx.Exec(ctx, `
				update policy_rollouts
				set status = 'rolled_back', completed_at = now(), paused_at = null
				where id = $1 and status in ('rolling', 'paused', 'halted', 'complete')`, *rolledBack); err != nil {
				return fmt.Errorf("close rolled-back rollout: %w", err)
			}
		}
		if opt.CarryRing && rolledBack == nil && speed != "emergency" {
			var reached *int16
			if err := tx.QueryRow(ctx, `
				select max(r.ring)
				from policy_rollouts r
				join policy_bundles older on older.id = r.bundle_id
				join policy_bundles newer on newer.id = $2
				where r.tenant_id = $1
				  and r.status in `+activeStatuses+`
				  and older.device_group_id is not distinct from newer.device_group_id`,
				tenantID, bundleID).Scan(&reached); err != nil {
				return fmt.Errorf("read the ring to carry on from: %w", err)
			}
			if reached != nil {
				r.Ring = *reached
			}
		}
		if _, err := tx.Exec(ctx, `
			update policy_rollouts r
			set status = 'superseded', completed_at = now(), paused_at = null
			from policy_bundles older, policy_bundles newer
			where r.tenant_id = $1
			  and r.status in `+activeStatuses+`
			  and older.id = r.bundle_id
			  and newer.id = $2
			  and older.device_group_id is not distinct from newer.device_group_id`,
			tenantID, bundleID); err != nil {
			return fmt.Errorf("supersede older rollouts: %w", err)
		}
		return tx.QueryRow(ctx, `
			insert into policy_rollouts (id, tenant_id, bundle_id, ring, auto_promote, speed, soak_seconds)
			values ($1, $2, $3, $4, $5, $6, $7)
			returning started_at, ring_entered_at`,
			r.ID, r.TenantID, r.BundleID, r.Ring, r.AutoPromote, r.Speed, r.SoakSeconds,
		).Scan(&r.StartedAt, &r.RingEnteredAt)
	})
	if err != nil {
		return Rollout{}, fmt.Errorf("store: create rollout: %w", err)
	}
	return r, nil
}

const rolloutColumns = `r.id, r.tenant_id, r.bundle_id, b.version, r.ring, r.status,
                        r.halt_reason, r.started_at, r.ring_entered_at, r.completed_at,
                        r.auto_promote, b.device_group_id, r.speed, r.soak_seconds,
                        r.held_at, r.held_reason, r.paused_at, r.pause_reason,
                        r.paused_seconds`

func scanRollout(row pgx.Row) (Rollout, error) {
	var r Rollout
	err := row.Scan(&r.ID, &r.TenantID, &r.BundleID, &r.BundleVersion, &r.Ring,
		&r.Status, &r.HaltReason, &r.StartedAt, &r.RingEnteredAt, &r.CompletedAt,
		&r.AutoPromote, &r.DeviceGroupID, &r.Speed, &r.SoakSeconds,
		&r.HeldAt, &r.HeldReason, &r.PausedAt, &r.PauseReason, &r.PausedSeconds)
	return r, err
}

// HoldRollout records that the impact gate is holding a rollout for a
// person. Returns true only the first time, so the caller notifies once per
// hold rather than once a minute.
func (db *DB) HoldRollout(ctx context.Context, tenantID, rolloutID uuid.UUID, reason string, at time.Time) (bool, error) {
	var held bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update policy_rollouts set held_at = $2, held_reason = $3
			where id = $1 and status = 'rolling' and held_at is null`,
			rolloutID, at, reason)
		if err != nil {
			return err
		}
		held = tag.RowsAffected() == 1
		return nil
	})
	return held, err
}

// ActiveRollout returns the rollout still making its way through the rings,
// moving or paused.
func (db *DB) ActiveRollout(ctx context.Context, tenantID uuid.UUID) (Rollout, error) {
	var r Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		r, err = scanRollout(tx.QueryRow(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			where r.status in `+activeStatuses+`
			order by b.version desc
			limit 1`))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Rollout{}, ErrNoRollout
	}
	return r, err
}

// ActiveRollouts returns every rollout still in progress, moving or paused,
// newest first: one per scope at most, since a publish supersedes the rollout
// in progress in its own scope, but the tenant-wide bundle and each device
// group roll independently.
func (db *DB) ActiveRollouts(ctx context.Context, tenantID uuid.UUID) ([]Rollout, error) {
	var out []Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			where r.status in `+activeStatuses+`
			order by b.version desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRollout(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// InRolloutScope is the SQL predicate for "this device receives the bundles
// of scope groupParam" (a uuid parameter, null for tenant-wide), against a
// devices row aliased as alias. Shared by every per-scope rollout query so
// the health gate and the impact gate judge the same population.
func InRolloutScope(alias, groupParam string) string {
	return `(case when ` + groupParam + `::uuid is null
	             then ` + alias + `.device_group_id is null
	                  or not exists (select 1 from policy_bundles scope_b
	                                 where scope_b.device_group_id = ` + alias + `.device_group_id)
	             else ` + alias + `.device_group_id = ` + groupParam + `::uuid end)`
}

// RolloutStatusStopped is the status ListRollouts and RolloutMoves report
// for a rollout closed as superseded that no newer bundle has overtaken yet:
// it stopped widening when the newer one was published, but the rings it
// reached still run it (LatestBundleForRing serves it there) until the newer
// one reaches them -- and a newer one rolled back or halted never does. It is
// a reading of the row, not a stored status.
const RolloutStatusStopped = "stopped"

// servedStatuses are the rollout statuses whose bundle a device in a reached
// ring is served. A superseded rollout is one of them: superseding stops a
// rollout widening (migration 0060), it does not take its bundle back from
// rings it already reached. Leaving it out served those rings the last
// complete bundle again -- a broad ring fell back to an older version
// because a newer one entered the pilot ring, and stayed there when that
// newer one was rolled back.
//
// A paused rollout is one too (0279): a pause stops it widening, and every
// ring it reached keeps running what it already has.
const servedStatuses = `('rolling', 'paused', 'complete', 'superseded')`

// rolloutStatusExpr is the status a person should read for the rollout row
// aliased r, of the bundle aliased b: "superseded" only once a newer bundle
// in the same scope that devices are actually served (rolling, complete, or
// itself superseded) has reached r's ring; until then RolloutStatusStopped.
// A newer bundle that only reached the pilot ring, or was rolled back or
// halted, has superseded nothing.
func rolloutStatusExpr(r, b string) string {
	return `case when ` + r + `.status = 'superseded' and not exists (
	            select 1 from policy_rollouts nr
	            join policy_bundles nb on nb.id = nr.bundle_id
	            where nr.tenant_id = ` + r + `.tenant_id
	              and nb.device_group_id is not distinct from ` + b + `.device_group_id
	              and nb.version > ` + b + `.version
	              and nr.status in ` + servedStatuses + `
	              and nr.ring >= ` + r + `.ring)
	        then '` + RolloutStatusStopped + `' else ` + r + `.status end`
}

// ListRollouts returns recent rollouts, newest first. A superseded rollout
// no newer bundle has overtaken reads RolloutStatusStopped.
func (db *DB) ListRollouts(ctx context.Context, tenantID uuid.UUID, limit int) ([]Rollout, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}

	var out []Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+strings.Replace(rolloutColumns, "r.status", rolloutStatusExpr("r", "b"), 1)+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			order by b.version desc
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			r, err := scanRollout(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// AdvanceRollout moves a rollout to the next ring, or completes it, but only
// when the row still holds expectedRing, the ring the caller read when it
// judged the ring soaked.
//
// The row lock alone is not enough on its own: it orders two promoters, it
// does not stop the second from applying evidence the first one's ring
// gathered. A second replica's promoter can read ring 2, soak, and be
// scheduled late; by the time it advances, the first replica has already put
// the row at ring 3. Without the guard it would move ring 3 to 4 on the
// strength of ring 2's soak -- a ring entered a moment ago and never soaked.
// Guarding the advance on the ring it was read at makes that stale advance a
// refusal (ErrStaleRollout), not a skipped ring.
func (db *DB) AdvanceRollout(ctx context.Context, tenantID, rolloutID uuid.UUID, expectedRing int16, now time.Time) (int16, error) {
	var ring int16

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Locked so two promoters -- one per replica -- cannot both advance the
		// same rollout and skip a ring; the guard below makes a late one a
		// refusal rather than the second advance.
		var status string
		if err := tx.QueryRow(ctx,
			`select ring, status from policy_rollouts where id = $1 for update`,
			rolloutID).Scan(&ring, &status); err != nil {
			return err
		}
		if status == RolloutStatusPaused {
			return ErrRolloutPaused
		}
		if status != "rolling" {
			return ErrNoRollout
		}
		if ring != expectedRing {
			// The row moved on since the caller read it: its soak evidence is
			// for a ring that is no longer the row's, and widening on it would
			// skip the ring now in place.
			return ErrStaleRollout
		}

		if ring >= MaxRing {
			_, err := tx.Exec(ctx, `
				update policy_rollouts
				set status = 'complete', completed_at = $2
				where id = $1`, rolloutID, now)
			return err
		}

		ring++
		_, err := tx.Exec(ctx, `
			update policy_rollouts
			set ring = $2, ring_entered_at = $3, held_at = null, held_reason = null,
			    paused_seconds = 0
			where id = $1`, rolloutID, ring, now)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNoRollout
	}
	return ring, err
}

// HaltRollout stops a rollout where it is, for good: a halted rollout is
// never resumed (PauseRollout is the temporary stop). A paused rollout may be
// halted too.
//
// The bundle already delivered to earlier rings stays delivered -- pulling it
// back would mean pushing another change to machines that are, as far as anyone
// knows, fine. Rolling back is a separate, deliberate act.
func (db *DB) HaltRollout(ctx context.Context, tenantID, rolloutID uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update policy_rollouts
			set status = 'halted', halt_reason = $2, paused_at = null
			where id = $1 and status in `+activeStatuses+``, rolloutID, reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoRollout
		}
		return nil
	})
}

// PauseRollout stops a rolling rollout widening until it is resumed (0279).
// The rings it reached keep its bundle, and its soak clock stops at now.
// ErrRolloutPaused when it is already paused, ErrNoRollout when it is not in
// progress at all. Bind the person's reason with WithMoveNote so the history
// row carries it; it is also kept on the row as pause_reason.
func (db *DB) PauseRollout(ctx context.Context, tenantID, rolloutID uuid.UUID, reason string, now time.Time) (Rollout, error) {
	var out Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx,
			`select status from policy_rollouts where id = $1 for update`,
			rolloutID).Scan(&status); err != nil {
			return err
		}
		switch status {
		case RolloutStatusPaused:
			return ErrRolloutPaused
		case "rolling":
		default:
			return ErrNoRollout
		}
		if _, err := tx.Exec(ctx, `
			update policy_rollouts
			set status = 'paused', paused_at = $2, pause_reason = nullif($3, '')
			where id = $1`, rolloutID, now, reason); err != nil {
			return err
		}
		var err error
		out, err = rolloutByIDTx(ctx, tx, rolloutID)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Rollout{}, ErrNoRollout
	}
	return out, err
}

// ResumeRollout puts a paused rollout back to rolling at the same ring
// (0279). The paused stretch is added to paused_seconds, so the ring's soak
// carries on from where it stood when it was paused. ErrRolloutNotPaused
// when it is rolling, ErrNoRollout when it is not in progress.
func (db *DB) ResumeRollout(ctx context.Context, tenantID, rolloutID uuid.UUID, now time.Time) (Rollout, error) {
	var out Rollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx,
			`select status from policy_rollouts where id = $1 for update`,
			rolloutID).Scan(&status); err != nil {
			return err
		}
		switch status {
		case "rolling":
			return ErrRolloutNotPaused
		case RolloutStatusPaused:
		default:
			return ErrNoRollout
		}
		// greatest(0, ...): a clock that stepped back must not give the
		// soak time it never served.
		if _, err := tx.Exec(ctx, `
			update policy_rollouts
			set status = 'rolling',
			    paused_seconds = paused_seconds
			        + greatest(0, floor(extract(epoch from ($2::timestamptz - paused_at))))::integer,
			    paused_at = null, pause_reason = null
			where id = $1`, rolloutID, now); err != nil {
			return err
		}
		var err error
		out, err = rolloutByIDTx(ctx, tx, rolloutID)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Rollout{}, ErrNoRollout
	}
	return out, err
}

func rolloutByIDTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Rollout, error) {
	return scanRollout(tx.QueryRow(ctx, `
		select `+rolloutColumns+`
		from policy_rollouts r
		join policy_bundles b on b.id = r.bundle_id
		where r.id = $1`, id))
}

// RolloutsReadyToPromote returns rolling rollouts that entered their ring
// before soakedBefore. The promoter passes a cutoff just ahead of now, so it
// sees all of them and lets rollout.Assess decide whether each may widen; a
// caller that wants only those whose soak has elapsed passes now minus the soak.
//
// System-scoped: the promoter is a background worker across every tenant, like
// the quarantine sweep.
func (db *DB) RolloutsReadyToPromote(ctx context.Context, soakedBefore time.Time) ([]Rollout, error) {
	var out []Rollout

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			-- Not only auto_promote rollouts: a cautious rollout is never
			-- widened by the promoter, but it is still halted on bad health
			-- and held on a spike, so it is still assessed. A paused
			-- rollout is not: a person stopped it and resumes it (0279).
			where r.status = 'rolling'
			  and r.ring_entered_at < $1`, soakedBefore)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			r, err := scanRollout(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// RolloutChangesSince returns the tenants that had a rollout row change after a
// cutoff: a ring promoted, a rollout completed, halted or superseded.
//
// System-scoped and cross-tenant on purpose, for the same reason as
// BundleHeadsSince: it is a fan-out signal that names no more than which tenant
// changed, and the poller that consumes it must watch every tenant at once.
// Every status is included -- waking a waiter that then finds nothing new for
// its ring is cheap, and missing a wake costs a whole long poll.
func (db *DB) RolloutChangesSince(ctx context.Context, since time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct tenant_id from policy_rollouts where updated_at > $1`, since)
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

// --- Bundle selection by ring ---------------------------------------------

// LatestBundleForRing returns the newest bundle a device in this ring may have.
//
// The join to policy_rollouts is what stages delivery: a bundle is only visible
// once its rollout has reached the requesting device's ring. A device in ring 3
// keeps serving the last bundle that reached ring 3 while a newer one sits in
// the canary -- including one whose rollout was superseded by that newer
// publish: it stopped widening, but ring 3 already had it (servedStatuses).
func (db *DB) LatestBundleForRing(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, ring int16) (Bundle, error) {
	var b Bundle

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select b.id, b.tenant_id, b.device_group_id, b.version, b.payload,
			       b.signature, b.signing_key_id, b.policy_count, b.compiled_at
			from policy_bundles b
			join policy_rollouts r on r.bundle_id = b.id
			where b.device_group_id is not distinct from $1
			  and r.ring >= $2
			  and r.status in `+servedStatuses+`
			order by b.version desc
			limit 1`, groupID, ring,
		).Scan(&b.ID, &b.TenantID, &b.DeviceGroupID, &b.Version, &b.Payload,
			&b.Signature, &b.SigningKeyID, &b.PolicyCount, &b.CompiledAt)
	})
	return b, err
}

// --- Device rings and health ----------------------------------------------

// DeviceRing returns a device's ring.
func (db *DB) DeviceRing(ctx context.Context, tenantID, deviceID uuid.UUID) (int16, error) {
	var ring int16
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select rollout_ring from devices where id = $1`, deviceID).Scan(&ring)
	})
	return ring, err
}

// PinDeviceRing assigns a device to a ring by hand, for the pilot group.
func (db *DB) PinDeviceRing(ctx context.Context, tenantID, deviceID uuid.UUID, ring int16) error {
	if ring < 0 || ring > MaxRing {
		return fmt.Errorf("store: ring %d is out of range", ring)
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update devices set rollout_ring = $2, ring_pinned = true where id = $1`,
			deviceID, ring)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RingHealth is the fleet's condition within one ring, on one bundle version.
type RingHealth struct {
	Ring            int16 `json:"ring"`
	Devices         int   `json:"devices"`
	Reporting       int   `json:"reporting"`
	OnVersion       int   `json:"on_version"`
	TotalCrashes    int64 `json:"total_crashes"`
	CrashedDevices  int   `json:"crashed_devices"`
	VerdictTimeouts int64 `json:"verdict_timeouts"`
	// VerdictOverloads: the ring's saturated-engine count, 0370. A timeout
	// beats the clock on one decision; an overload is the engine unable to
	// queue the next one, so the whole ring fails open at once.
	VerdictOverloads int64   `json:"verdict_overloads"`
	MaxRSSBytes      int64   `json:"max_rss_bytes"`
	AvgCPUPercent    float64 `json:"avg_cpu_percent"`

	// Enforcing is devices on this version whose mode is enforce, and Blocking
	// is how many of those report an attached kernel shim. A ring where the two
	// disagree has soaked without testing enforcement at all.
	Enforcing int `json:"enforcing"`
	Blocking  int `json:"blocking"`

	// ReportingOnVersion is devices on the bundle that have reported since
	// the cutoff. A device's bundle_version comes from its own heartbeat, and
	// a ring can fetch the bundle only once the rollout has entered it, so
	// these are devices that reported on this bundle within the ring's soak.
	// It is the reporting floor for automatic promotion
	// (rollout.MinReportingForAutoPromote).
	ReportingOnVersion int `json:"reporting_on_version"`
}

// HealthForRing aggregates the health counters of devices in a ring.
//
// Restricted to devices that have actually taken the bundle, because that is
// the population the promotion decision is about: a device still on the old
// version tells you nothing about whether the new one is safe.
//
// And restricted to the rollout's scope. Versions are numbered tenant-wide, so
// without this a device in another group, running that group's newer bundle,
// counted as having taken this one, and its crashes or its silence were held
// against a rollout it never received. groupID nil is the tenant-wide bundle,
// whose population is every device without a group plus every device whose
// group has never had a bundle of its own (those fall back to the tenant-wide
// one; see bundle.Service.LatestForRing).
func (db *DB) HealthForRing(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, ring int16, version int64, since time.Time) (RingHealth, error) {
	h := RingHealth{Ring: ring}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select
			  count(*),
			  count(*) filter (where health_reported_at > $3),
			  count(*) filter (where bundle_version >= $2),
			  coalesce(sum(health_crashes) filter (where bundle_version >= $2), 0),
			  count(*) filter (where bundle_version >= $2 and health_crashes > 0),
			  coalesce(sum(health_verdict_timeouts) filter (where bundle_version >= $2), 0),
			  coalesce(sum(health_verdict_overloads) filter (where bundle_version >= $2), 0),
			  coalesce(max(health_rss_bytes) filter (where bundle_version >= $2), 0),
			  coalesce(avg(health_cpu_percent) filter (where bundle_version >= $2), 0),
			  count(*) filter (where bundle_version >= $2 and mode = 'enforce'),
			  count(*) filter (where bundle_version >= $2 and mode = 'enforce'
			                     and health_shim_healthy),
			  count(*) filter (where bundle_version >= $2 and health_reported_at > $3)
			from devices
			where rollout_ring = $1 and quarantined_at is null and retired_at is null
			  and `+InRolloutScope("devices", "$4")+``,
			ring, version, since, groupID,
		).Scan(&h.Devices, &h.Reporting, &h.OnVersion, &h.TotalCrashes,
			&h.CrashedDevices, &h.VerdictTimeouts, &h.VerdictOverloads, &h.MaxRSSBytes, &h.AvgCPUPercent,
			&h.Enforcing, &h.Blocking, &h.ReportingOnVersion)
	})
	return h, err
}

// --- Kill switch ----------------------------------------------------------

// EnforcementState is the tenant's kill-switch position.
type EnforcementState struct {
	Disabled   bool       `json:"disabled"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// SetEnforcement flips the kill switch for a tenant.
func (db *DB) SetEnforcement(ctx context.Context, tenantID uuid.UUID, disabled bool, reason string, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return SetEnforcementTx(ctx, tx, tenantID, disabled, reason, now)
	})
}

// SetEnforcementTx is SetEnforcement inside a tenant transaction the caller
// already holds, so an approved change can commit with its audit row.
func SetEnforcementTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, disabled bool, reason string, now time.Time) error {
	var at *time.Time
	if disabled {
		at = &now
	}
	tag, err := tx.Exec(ctx, `
		update tenants
		set enforcement_disabled = $2,
		    enforcement_disabled_at = $3,
		    enforcement_disabled_reason = nullif($4, '')
		where id = $1`, tenantID, disabled, at, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// Enforcement reads the kill-switch position.
//
// System-scoped and deliberately its own tiny query. It is consulted on every
// agent heartbeat, and it has to keep working when whatever else is wrong is
// wrong -- which is the whole reason the switch exists.
func (db *DB) Enforcement(ctx context.Context, tenantID uuid.UUID) (EnforcementState, error) {
	var s EnforcementState
	var reason *string

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select enforcement_disabled, enforcement_disabled_at, enforcement_disabled_reason
			from tenants where id = $1`, tenantID,
		).Scan(&s.Disabled, &s.DisabledAt, &reason)
	})
	if reason != nil {
		s.Reason = *reason
	}
	return s, err
}

// SetDerivedRing assigns a device its hash-derived ring, leaving pinned
// devices alone.
func (db *DB) SetDerivedRing(ctx context.Context, tenantID, deviceID uuid.UUID, ring int16) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update devices set rollout_ring = $2
			where id = $1 and not ring_pinned`, deviceID, ring)
		return err
	})
}

// RingCount is how many devices sit in one ring, and how many of them are on
// the newest bundle that has reached it.
type RingCount struct {
	Ring    int16 `json:"ring"`
	Devices int   `json:"devices"`
	Pinned  int   `json:"pinned"`
}

// RingCounts is the fleet's distribution across the rings.
//
// Every ring appears, including empty ones. An operator looking at a rollout
// needs to see that the canary ring is empty -- that is the difference between
// "waiting for evidence" and "there will never be any".
func (db *DB) RingCounts(ctx context.Context, tenantID uuid.UUID) ([]RingCount, error) {
	counts := make([]RingCount, MaxRing+1)
	for i := range counts {
		counts[i].Ring = int16(i)
	}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select rollout_ring, count(*), count(*) filter (where ring_pinned)
			from devices
			where quarantined_at is null and retired_at is null
			group by rollout_ring`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var ring int16
			var devices, pinned int
			if err := rows.Scan(&ring, &devices, &pinned); err != nil {
				return err
			}
			if ring >= 0 && int(ring) < len(counts) {
				counts[ring].Devices = devices
				counts[ring].Pinned = pinned
			}
		}
		return rows.Err()
	})
	return counts, err
}

// UnpinDeviceRing returns a device to its derived ring.
//
// Taking a machine out of the pilot group has to put it back where the hash
// says it belongs, not leave it wherever it was pinned. Otherwise every
// promotion out of the pilot group quietly reshapes the ring distribution, and
// the shares the promoter reasons about stop being true.
func (db *DB) UnpinDeviceRing(ctx context.Context, tenantID, deviceID uuid.UUID) (int16, error) {
	var ring int16
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		ring = RingForSizes(deviceID, ringSizesTx(ctx, tx, tenantID))
		tag, err := tx.Exec(ctx, `
			update devices set rollout_ring = $2, ring_pinned = false where id = $1`,
			deviceID, ring)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	return ring, err
}
