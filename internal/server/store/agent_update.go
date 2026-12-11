package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrNoAgentUpdate is returned for an agent update rollout that does not
	// exist, or is not in the state the caller needs.
	ErrNoAgentUpdate = errors.New("store: no such agent update")

	// ErrStaleAgentUpdate is the refusal of an advance whose expected ring no
	// longer matches the row (see AdvanceAgentUpdate).
	ErrStaleAgentUpdate = errors.New("store: the agent update moved on; its ring no longer matches the one you read")

	// ErrAgentUpdatePaused is a pause of an update that is already paused.
	ErrAgentUpdatePaused = errors.New("store: the agent update is already paused")
	// ErrAgentUpdateNotPaused is a resume of an update that is not paused.
	ErrAgentUpdateNotPaused = errors.New("store: the agent update is not paused")
)

// AgentUpdateRollout is one agent version's progress through the rings
// (0096). The same ring model as a policy Rollout, but tenant-wide: there is
// one agent binary per platform, not one per device group.
type AgentUpdateRollout struct {
	ID              uuid.UUID `json:"id"`
	TenantID        uuid.UUID `json:"tenant_id"`
	Version         string    `json:"version"`
	PreviousVersion *string   `json:"previous_version,omitempty"`
	// Rollback marks a row created by rolling back; it is complete at every
	// ring from the start.
	Rollback    bool    `json:"rollback"`
	Ring        int16   `json:"ring"`
	Status      string  `json:"status"`
	Speed       string  `json:"speed"`
	AutoPromote bool    `json:"auto_promote"`
	SoakSeconds *int    `json:"soak_seconds,omitempty"`
	HaltReason  *string `json:"halt_reason,omitempty"`
	// PausedAt and PauseReason are set while a person has the update paused
	// (0642). PausedSeconds is the paused time already spent in the current
	// ring, which its soak does not count (SoakElapsed).
	PausedAt      *time.Time `json:"paused_at,omitempty"`
	PauseReason   *string    `json:"pause_reason,omitempty"`
	PausedSeconds int        `json:"paused_seconds"`
	StartedBy     *uuid.UUID `json:"started_by,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	RingEnteredAt time.Time  `json:"ring_entered_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	// Files is file name -> SHA-256 of every platform's binary.
	Files map[string]string `json:"files"`
	// Seq is the number signed into the descriptor (0122): strictly
	// increasing per tenant, 0 on rows signed before it existed. Devices
	// refuse an offer numbered at or below the highest they have acted on.
	Seq int64 `json:"seq"`
	// Descriptor and Signature are handed to devices unchanged; never sent to
	// the console, which has no use for them.
	Descriptor []byte `json:"-"`
	Signature  []byte `json:"-"`
}

const agentUpdateColumns = `u.id, u.tenant_id, u.version, u.previous_version, u.rollback, u.ring,
	u.status, u.speed, u.auto_promote, u.soak_seconds, u.halt_reason, u.started_by,
	u.started_at, u.ring_entered_at, u.completed_at, u.files, u.descriptor, u.signature, u.seq,
	u.paused_at, u.pause_reason, u.paused_seconds`

func scanAgentUpdate(row pgx.Row) (AgentUpdateRollout, error) {
	var u AgentUpdateRollout
	err := row.Scan(&u.ID, &u.TenantID, &u.Version, &u.PreviousVersion, &u.Rollback, &u.Ring,
		&u.Status, &u.Speed, &u.AutoPromote, &u.SoakSeconds, &u.HaltReason, &u.StartedBy,
		&u.StartedAt, &u.RingEnteredAt, &u.CompletedAt, &u.Files, &u.Descriptor, &u.Signature, &u.Seq,
		&u.PausedAt, &u.PauseReason, &u.PausedSeconds)
	if u.Files == nil {
		u.Files = map[string]string{}
	}
	return u, err
}

// CreateAgentUpdateTx records a start or a rollback inside a transaction the
// caller holds, so the row and the audit line that records it commit or roll
// back together (P1-1). CreateAgentUpdate is the one-transaction form.
//
// A start (u.Status "rolling", u.Ring the pilot ring) supersedes whatever
// update is still rolling: one moves at a time. A rollback (rolledBack set)
// closes that rollout as rolled_back in the same transaction, so there is
// never a moment at which both the bad version and its replacement are
// offered.
func (db *DB) CreateAgentUpdateTx(ctx context.Context, tx pgx.Tx, u AgentUpdateRollout, rolledBack *uuid.UUID) (AgentUpdateRollout, error) {
	if u.ID == uuid.Nil {
		u.ID = NewID()
	}
	if u.Status == "" {
		u.Status = "rolling"
	}
	if u.Speed == "" {
		u.Speed = "standard"
	}
	if u.Files == nil {
		u.Files = map[string]string{}
	}
	if rolledBack != nil {
		tag, err := tx.Exec(ctx, `
			update agent_update_rollouts
			set status = 'rolled_back', completed_at = now()
			where id = $1 and status in ('rolling', 'paused', 'halted', 'complete', 'superseded')`, *rolledBack)
		if err != nil {
			return AgentUpdateRollout{}, fmt.Errorf("close rolled-back update: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return AgentUpdateRollout{}, ErrNoAgentUpdate
		}
	}
	if _, err := tx.Exec(ctx, `
		update agent_update_rollouts
		set status = 'superseded', completed_at = now()
		where status in ('rolling', 'paused')`); err != nil {
		return AgentUpdateRollout{}, fmt.Errorf("supersede older update: %w", err)
	}
	if err := tx.QueryRow(ctx, `
		insert into agent_update_rollouts (id, tenant_id, version, previous_version, rollback,
		    ring, status, speed, auto_promote, soak_seconds, files, descriptor, signature,
		    started_by, completed_at, seq)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
		        case when $7 = 'complete' then now() end, $15)
		returning started_at, ring_entered_at, completed_at`,
		u.ID, u.TenantID, u.Version, u.PreviousVersion, u.Rollback, u.Ring, u.Status,
		u.Speed, u.AutoPromote, u.SoakSeconds, u.Files, u.Descriptor, u.Signature, u.StartedBy,
		u.Seq,
	).Scan(&u.StartedAt, &u.RingEnteredAt, &u.CompletedAt); err != nil {
		return AgentUpdateRollout{}, err
	}
	return u, nil
}

func (db *DB) CreateAgentUpdate(ctx context.Context, u AgentUpdateRollout, rolledBack *uuid.UUID) (AgentUpdateRollout, error) {
	err := db.InTenant(ctx, u.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		u, err = db.CreateAgentUpdateTx(ctx, tx, u, rolledBack)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrNoAgentUpdate) {
			return AgentUpdateRollout{}, err
		}
		return AgentUpdateRollout{}, fmt.Errorf("store: create agent update: %w", err)
	}
	return u, nil
}

// NextAgentUpdateSeq draws the number for an agent update about to be
// signed (0122). One sequence serves every tenant, so the numbers a tenant
// sees have gaps but only ever increase.
func (db *DB) NextAgentUpdateSeq(ctx context.Context, tenantID uuid.UUID) (int64, error) {
	var seq int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		seq, err = db.NextAgentUpdateSeqTx(ctx, tx)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: next agent update sequence: %w", err)
	}
	return seq, nil
}

// NextAgentUpdateSeqTx is the draw inside a transaction the caller holds.
func (db *DB) NextAgentUpdateSeqTx(ctx context.Context, tx pgx.Tx) (int64, error) {
	var seq int64
	err := tx.QueryRow(ctx, `select nextval('agent_update_seq')`).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("store: next agent update sequence: %w", err)
	}
	return seq, nil
}

// AgentUpdateByID reads one agent update rollout.
func (db *DB) AgentUpdateByID(ctx context.Context, tenantID, id uuid.UUID) (AgentUpdateRollout, error) {
	var u AgentUpdateRollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		u, err = db.AgentUpdateByIDTx(ctx, tx, id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentUpdateRollout{}, ErrNoAgentUpdate
	}
	return u, err
}

// AgentUpdateByIDTx is the read inside a transaction the caller holds (RLE:
// a handler that then moves the row writes under the same one).
func (db *DB) AgentUpdateByIDTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (AgentUpdateRollout, error) {
	var u AgentUpdateRollout
	var err error
	u, err = scanAgentUpdate(tx.QueryRow(ctx, `
		select `+agentUpdateColumns+` from agent_update_rollouts u where u.id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AgentUpdateRollout{}, ErrNoAgentUpdate
		}
		return AgentUpdateRollout{}, err
	}
	return u, nil
}

// ListAgentUpdates returns a tenant's agent update rollouts, newest first.
func (db *DB) ListAgentUpdates(ctx context.Context, tenantID uuid.UUID, limit int) ([]AgentUpdateRollout, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var out []AgentUpdateRollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+agentUpdateColumns+` from agent_update_rollouts u
			order by u.seq desc, u.started_at desc, u.id
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanAgentUpdate(rows)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// AgentUpdateTargetForRing is the version a device in ring is offered: the
// newest update (highest seq, then latest start), not rolled back, that has
// reached the ring. ErrNoAgentUpdate when none has.
func (db *DB) AgentUpdateTargetForRing(ctx context.Context, tenantID uuid.UUID, ring int16) (AgentUpdateRollout, error) {
	var u AgentUpdateRollout
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		u, err = db.AgentUpdateTargetForRingTx(ctx, tx, ring)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentUpdateRollout{}, ErrNoAgentUpdate
	}
	return u, err
}

// AgentUpdateTargetForRingTx is the offer read inside a transaction the
// caller holds (P1-1: a start that refuses on it writes its row under the
// same one).
func (db *DB) AgentUpdateTargetForRingTx(ctx context.Context, tx pgx.Tx, ring int16) (AgentUpdateRollout, error) {
	var u AgentUpdateRollout
	var err error
	u, err = scanAgentUpdate(tx.QueryRow(ctx, `
		select `+agentUpdateColumns+` from agent_update_rollouts u
		where u.ring >= $1 and u.status <> 'rolled_back'
		order by u.seq desc, u.started_at desc, u.id
		limit 1`, ring))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AgentUpdateRollout{}, ErrNoAgentUpdate
		}
		return AgentUpdateRollout{}, err
	}
	return u, nil
}

// AgentUpdateRolloutsToPromote returns every rolling agent update across all
// tenants, for the promoter. System-scoped like RolloutsReadyToPromote.
func (db *DB) AgentUpdateRolloutsToPromote(ctx context.Context) ([]AgentUpdateRollout, error) {
	var out []AgentUpdateRollout
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+agentUpdateColumns+` from agent_update_rollouts u
			where u.status = 'rolling'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanAgentUpdate(rows)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// AdvanceAgentUpdateTx moves an agent update to the next ring, or completes
// it at the last, inside a transaction the caller holds. Row-locked, like
// AdvanceRollout, so two promoters cannot run the same advance; and guarded
// on expectedRing, the ring the caller read when it judged the ring soaked,
// so a late second replica is a refusal (ErrStaleAgentUpdate), not a skip of
// the ring now in place. AdvanceAgentUpdate is the one-transaction form.
func (db *DB) AdvanceAgentUpdateTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, expectedRing int16, now time.Time) (int16, error) {
	var ring int16
	var status string
	if err := tx.QueryRow(ctx, `
		select ring, status from agent_update_rollouts where id = $1 for update`,
		id).Scan(&ring, &status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrNoAgentUpdate
		}
		return 0, err
	}
	if status != "rolling" {
		return 0, ErrNoAgentUpdate
	}
	if ring != expectedRing {
		return 0, ErrStaleAgentUpdate
	}
	if ring >= MaxRing {
		if _, err := tx.Exec(ctx, `
			update agent_update_rollouts set status = 'complete', completed_at = $2
			where id = $1`, id, now); err != nil {
			return 0, err
		}
		return ring, nil
	}
	// gaps-p8 (GC5): a standing hold keeps every update where it is, by
	// hand or by the promoter, until the workspace resumes.
	held, err := agentUpdateHeldTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	if held {
		return 0, ErrAgentUpdateHeld
	}
	ring++
	if _, err := tx.Exec(ctx, `
		update agent_update_rollouts set ring = $2, ring_entered_at = $3, paused_seconds = 0
		where id = $1`, id, ring, now); err != nil {
		return 0, err
	}
	return ring, nil
}

func (db *DB) AdvanceAgentUpdate(ctx context.Context, tenantID, id uuid.UUID, expectedRing int16, now time.Time) (int16, error) {
	var ring int16
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ring, err = db.AdvanceAgentUpdateTx(ctx, tx, tenantID, id, expectedRing, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	return ring, nil
}

// HaltAgentUpdateTx stops a rolling agent update where it is, inside a
// transaction the caller holds. Rings it reached keep the version: taking it
// back is a rollback, a separate act. HaltAgentUpdate is the one-transaction
// form.
func (db *DB) HaltAgentUpdateTx(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, reason string) error {
	if len(reason) > 1000 {
		reason = reason[:1000]
	}
	tag, err := tx.Exec(ctx, `
		update agent_update_rollouts set status = 'halted', halt_reason = $2
		where id = $1 and status in ('rolling', 'paused')`, id, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNoAgentUpdate
	}
	return nil
}

func (db *DB) HaltAgentUpdate(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.HaltAgentUpdateTx(ctx, tx, tenantID, id, reason)
	})
}

// PauseAgentUpdate pauses a rolling agent update where it is, in one transaction.
// It returns ErrAgentUpdatePaused when it already is, ErrNoAgentUpdate otherwise.
func (db *DB) PauseAgentUpdate(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.PauseAgentUpdateTx(ctx, tx, id, reason, time.Now())
	})
}

// AgentUpdateReport is what a device's heartbeat says about its agent: the
// version it runs and, when it has been offered an update, where that stands.
type AgentUpdateReport struct {
	// Version is the running agent's version; empty leaves the stored one.
	Version string
	// State, Target and Detail are nil-able as a group: State empty leaves
	// the stored update columns alone (an agent older than self-update).
	State  string
	Target string
	Detail string
	At     time.Time
}

// validUpdateStates mirrors the devices.agent_update_state check.
var validUpdateStates = map[string]bool{
	"downloading": true, "installing": true, "restarting": true, "confirming": true,
	"updated": true, "failed": true, "refused": true, "managed": true,
}

// AgentUpdateCheckIn records a device's agent report and returns the update
// it should be offered, if any: in one transaction, so a heartbeat costs one
// more round trip and not two.
//
// The offer is the newest update (highest seq, then latest start), not rolled
// back, whose ring has reached the device's ring. ok is false when there is
// none, or when the device already runs it.
func (db *DB) AgentUpdateCheckIn(ctx context.Context, tenantID, deviceID uuid.UUID, rep AgentUpdateReport) (AgentUpdateRollout, bool, error) {
	var (
		offer AgentUpdateRollout
		found bool
	)
	state := rep.State
	if state != "" && !validUpdateStates[state] {
		state = ""
	}
	if len(rep.Target) > 64 {
		rep.Target = rep.Target[:64]
	}
	if len(rep.Detail) > 500 {
		rep.Detail = rep.Detail[:500]
	}
	if len(rep.Version) > 64 {
		rep.Version = rep.Version[:64]
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var ring int16
		var running *string
		var mode string
		if err := tx.QueryRow(ctx, `
			update devices set
			  agent_version = case when $2 <> '' then $2 else agent_version end,
			  -- "managed" is what an older package-installed agent said about
			  -- itself. Once the device reports a different version (it was
			  -- upgraded, by hand or otherwise) that sentence describes an
			  -- agent that is gone: clear it rather than keep telling the
			  -- console to install a version by hand. (SET reads the old row.)
			  agent_update_state  = case when $3 <> '' then $3
			                             when $2 <> '' and agent_version is distinct from $2 and agent_update_state = 'managed' then null
			                             else agent_update_state end,
			  agent_update_target = case when $3 <> '' then nullif($4, '')
			                             when $2 <> '' and agent_version is distinct from $2 and agent_update_state = 'managed' then null
			                             else agent_update_target end,
			  agent_update_detail = case when $3 <> '' then nullif($5, '')
			                             when $2 <> '' and agent_version is distinct from $2 and agent_update_state = 'managed' then null
			                             else agent_update_detail end,
			  agent_update_at     = case when $3 <> '' then $6 else agent_update_at end
			where id = $1
			returning rollout_ring, agent_version, agent_update_mode`,
			deviceID, rep.Version, state, rep.Target, rep.Detail, rep.At,
		).Scan(&ring, &running, &mode); err != nil {
			return err
		}
		var err error
		// The ring's offer: the newest update whose ring has reached the
		// device's. An always-automatic device does not wait for its ring
		// (any update still rolling or complete), and a held one is offered
		// nothing by its ring (0634).
		ringOffer := mode != DeviceUpdateHold
		if ringOffer {
			offer, err = scanAgentUpdate(tx.QueryRow(ctx, `
				select `+agentUpdateColumns+` from agent_update_rollouts u
				where u.status <> 'rolled_back'
				  and (u.ring >= $1 or ($2 and u.status in ('rolling', 'complete')))
				order by u.seq desc, u.started_at desc, u.id
				limit 1`, ring, mode == DeviceUpdateAuto))
			if errors.Is(err, pgx.ErrNoRows) {
				ringOffer = false
			} else if err != nil {
				return err
			}
		}
		// An offer made to this device alone (Update now, or an
		// always-automatic device ahead of any rollout) wins when it is
		// numbered higher: the sequence orders it against every rollout and
		// rollback, as the device itself does.
		var one AgentUpdateRollout
		err = tx.QueryRow(ctx, `
			select version, seq, files, descriptor, signature from device_agent_update_offers
			where device_id = $1`, deviceID).
			Scan(&one.Version, &one.Seq, &one.Files, &one.Descriptor, &one.Signature)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		case !ringOffer || one.Seq > offer.Seq:
			one.TenantID = tenantID
			offer, ringOffer = one, true
		}
		if !ringOffer {
			return nil
		}
		found = running == nil || *running != offer.Version
		return nil
	})
	if err != nil {
		return AgentUpdateRollout{}, false, err
	}
	return offer, found, nil
}

// AgentRingHealth is how the devices in one ring are doing on one agent
// version: the evidence the agent update promoter judges a ring by.
type AgentRingHealth struct {
	Ring int16 `json:"ring"`
	// Devices is every active device in the ring, and OnVersion those that
	// report running the version.
	Devices   int `json:"devices"`
	OnVersion int `json:"on_version"`
	// Updating are devices that are downloading, installing (a package
	// install, 0633) or restarting into it.
	Updating int `json:"updating"`
	// Failed reported that the update did not happen or did not hold,
	// including a new binary that did not stay up and was swapped back.
	Failed int `json:"failed"`
	// Silent said they were installing or restarting into the version and have not been
	// heard from since the silence cutoff: the new binary never checked in.
	// A binary that does not start leaves exactly this behind. A device that
	// ran the version and then went quiet is not counted -- that is a laptop
	// closed for the night far more often than a bad release.
	Silent int `json:"silent"`
	// Refused are devices that do not update themselves (per-user or
	// -insecure installs); not a failure of the version.
	Refused int `json:"refused"`
	// Managed are devices installed from the deb or rpm, which their
	// package manager updates (0108). Not a failure of the version either:
	// they reach it when the organisation's repository does, and count as
	// on the version from then.
	Managed         int   `json:"managed"`
	CrashedDevices  int   `json:"crashed_devices"`
	TotalCrashes    int64 `json:"total_crashes"`
	VerdictTimeouts int64 `json:"verdict_timeouts"`
	// VerdictOverloads: the ring's saturated-engine fail-open count, 0370.
	VerdictOverloads int64 `json:"verdict_overloads"`
	// Others and OthersCrashed are the same ring's devices on any other
	// version: the baseline a crash rate is compared with.
	Others        int `json:"others"`
	OthersCrashed int `json:"others_crashed"`
	// Reporting are devices running the version that have checked in since
	// the cutoff (the time the update entered this ring): the reporting floor
	// for automatic promotion (rollout.MinReportingForAutoPromote).
	Reporting int `json:"reporting"`
}

// Taken is how many devices have tried the version: running it, failed on
// it, or gone quiet restarting into it.
func (h AgentRingHealth) Taken() int { return h.OnVersion + h.Failed + h.Silent }

// AgentRingHealthFor aggregates ring's devices against version. silentBefore
// is the last-seen cutoff below which a device that took the version counts
// as silent; silent devices are counted even once quarantined, because the
// quarantine sweep removing them from the ring must not make a ring look
// healthier. reportedSince is the cutoff for Reporting: a device on the
// version counts once it has been seen at or after it.
func (db *DB) AgentRingHealthFor(ctx context.Context, tenantID uuid.UUID, ring int16, version string, silentBefore, reportedSince time.Time) (AgentRingHealth, error) {
	var h AgentRingHealth
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		h, err = db.AgentRingHealthForTx(ctx, tx, tenantID, ring, version, silentBefore, reportedSince)
		return err
	})
	return h, err
}

// AgentRingHealthForTx is the aggregate inside a transaction the caller holds:
// a ring judged under it is widened under the same one, so the evidence a
// promotion rests on and the advance that uses it cannot drift apart.
func (db *DB) AgentRingHealthForTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, ring int16, version string, silentBefore, reportedSince time.Time) (AgentRingHealth, error) {
	h := AgentRingHealth{Ring: ring}
	err := tx.QueryRow(ctx, `
			select
			  count(*) filter (where active),
			  count(*) filter (where active and on_version),
			  count(*) filter (where active and not on_version
			                     and agent_update_target = $2
			                     and agent_update_state in ('downloading', 'installing', 'restarting')
			                     and not silent),
			  count(*) filter (where active and not on_version
			                     and agent_update_target = $2 and agent_update_state = 'failed'),
			  count(*) filter (where silent),
			  count(*) filter (where active and agent_update_target = $2
			                     and agent_update_state = 'refused'),
			  count(*) filter (where active and not on_version and agent_update_target = $2
			                     and agent_update_state = 'managed'),
			  count(*) filter (where active and on_version and health_crashes > 0),
			  coalesce(sum(health_crashes) filter (where active and on_version), 0),
			  coalesce(sum(health_verdict_timeouts) filter (where active and on_version), 0),
			  coalesce(sum(health_verdict_overloads) filter (where active and on_version), 0),
			  count(*) filter (where active and not on_version),
			  count(*) filter (where active and not on_version and health_crashes > 0),
			  count(*) filter (where active and on_version and last_seen_at >= $4)
			from (
			  select d.*,
			         d.quarantined_at is null as active,
			         coalesce(d.agent_version = $2, false) as on_version,
			         (not coalesce(d.agent_version = $2, false)
			          and d.agent_update_target = $2 and d.agent_update_state in ('installing', 'restarting')
			          and coalesce(d.last_seen_at, d.enrolled_at) < $3) as silent
			  from devices d
			  where d.rollout_ring = $1 and d.retired_at is null
			) x`,
		ring, version, silentBefore, reportedSince,
	).Scan(&h.Devices, &h.OnVersion, &h.Updating, &h.Failed, &h.Silent, &h.Refused, &h.Managed,
		&h.CrashedDevices, &h.TotalCrashes, &h.VerdictTimeouts, &h.VerdictOverloads,
		&h.Others, &h.OthersCrashed, &h.Reporting)
	return h, err
}

// AgentVersionCount is how many of a ring's devices run one agent version.
type AgentVersionCount struct {
	Ring    int16  `json:"ring"`
	Version string `json:"version"`
	Devices int    `json:"devices"`
}

// AgentVersionsByRing is the fleet's agent versions, ring by ring, busiest
// version first. A device that has never reported a version counts as "".
func (db *DB) AgentVersionsByRing(ctx context.Context, tenantID uuid.UUID) ([]AgentVersionCount, error) {
	var out []AgentVersionCount
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select rollout_ring, coalesce(agent_version, ''), count(*)
			from devices
			where quarantined_at is null and retired_at is null
			group by 1, 2
			order by 1, 3 desc, 2`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c AgentVersionCount
			if err := rows.Scan(&c.Ring, &c.Version, &c.Devices); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// NotSeenDevices counts the devices still in the fleet that are quarantined
// for not checking in for 60 days. The ring counts leave them out, so the
// console can say how many it left out rather than show a fleet that does
// not add up. They are counted again, and offered updates again, as soon as
// they check in (Heartbeat clears the quarantine).
func (db *DB) NotSeenDevices(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from devices
			where quarantined_at is not null and retired_at is null`).Scan(&n)
	})
	return n, err
}

// AgentUpdateStateCount is how many devices report one update state for one
// target version.
type AgentUpdateStateCount struct {
	State   string `json:"state"`
	Target  string `json:"target"`
	Devices int    `json:"devices"`
}

// AgentUpdateStates counts the update states devices report, for the console.
func (db *DB) AgentUpdateStates(ctx context.Context, tenantID uuid.UUID) ([]AgentUpdateStateCount, error) {
	var out []AgentUpdateStateCount
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select agent_update_state, coalesce(agent_update_target, ''), count(*)
			from devices
			where agent_update_state is not null and quarantined_at is null and retired_at is null
			group by 1, 2
			order by 3 desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c AgentUpdateStateCount
			if err := rows.Scan(&c.State, &c.Target, &c.Devices); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// DeviceAgentUpdate is one device's agent version and update state.
type DeviceAgentUpdate struct {
	AgentVersion string `json:"agent_version"`
	Ring         int16  `json:"ring"`
	// Mode is the device's own choice: follow, auto or hold (0634).
	Mode string `json:"mode"`
	// DirectOffer is the version offered to this device alone, if any.
	DirectOffer *string    `json:"direct_offer,omitempty"`
	State       *string    `json:"state,omitempty"`
	Target      *string    `json:"target,omitempty"`
	Detail      *string    `json:"detail,omitempty"`
	At          *time.Time `json:"at,omitempty"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`
}

// DeviceAgentUpdateOf reads one device's agent version and update state.
// pgx.ErrNoRows for a device that is not the tenant's.
func (db *DB) DeviceAgentUpdateOf(ctx context.Context, tenantID, deviceID uuid.UUID) (DeviceAgentUpdate, error) {
	var d DeviceAgentUpdate
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select coalesce(d.agent_version, ''), d.rollout_ring, d.agent_update_state,
			       d.agent_update_target, d.agent_update_detail, d.agent_update_at, d.last_seen_at,
			       d.agent_update_mode, o.version
			from devices d
			left join device_agent_update_offers o on o.device_id = d.id
			where d.id = $1`, deviceID,
		).Scan(&d.AgentVersion, &d.Ring, &d.State, &d.Target, &d.Detail, &d.At, &d.LastSeenAt,
			&d.Mode, &d.DirectOffer)
	})
	return d, err
}

// FleetAgentVersion is the agent version most active devices run, "" for a
// fleet that has reported none. What an update's rollback restores when no
// earlier update recorded one.
func (db *DB) FleetAgentVersion(ctx context.Context, tenantID uuid.UUID) (string, error) {
	var v string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select agent_version from devices
			where quarantined_at is null and retired_at is null
			  and agent_version is not null and agent_version <> ''
			group by agent_version
			order by count(*) desc, agent_version
			limit 1`).Scan(&v)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return v, err
}

// SoakElapsed is how long the update's current ring has soaked at now: the
// time since it entered the ring, less every paused stretch. While paused the
// clock stands still at the moment the pause began.
func (u AgentUpdateRollout) SoakElapsed(now time.Time) time.Duration {
	end := now
	if u.PausedAt != nil {
		end = *u.PausedAt
	}
	d := end.Sub(u.RingEnteredAt) - time.Duration(u.PausedSeconds)*time.Second
	if d < 0 {
		return 0
	}
	return d
}

// PauseAgentUpdateTx pauses a rolling agent update where it is, inside a
// transaction the caller holds (0642). ErrAgentUpdatePaused when it already
// is, ErrNoAgentUpdate when it is not in progress.
func (db *DB) PauseAgentUpdateTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, reason string, now time.Time) error {
	if len(reason) > 1000 {
		reason = reason[:1000]
	}
	var status string
	if err := tx.QueryRow(ctx,
		`select status from agent_update_rollouts where id = $1 for update`, id).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoAgentUpdate
		}
		return err
	}
	switch status {
	case "paused":
		return ErrAgentUpdatePaused
	case "rolling":
	default:
		return ErrNoAgentUpdate
	}
	_, err := tx.Exec(ctx, `
		update agent_update_rollouts
		set status = 'paused', paused_at = $2, pause_reason = nullif($3, '')
		where id = $1`, id, now, reason)
	return err
}

// ResumeAgentUpdateTx puts a paused agent update back to rolling at the same
// ring. The paused stretch is added to paused_seconds, so the ring's soak
// carries on from where it stood. ErrAgentUpdateNotPaused when it is rolling,
// ErrNoAgentUpdate when it is not in progress.
func (db *DB) ResumeAgentUpdateTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) error {
	var status string
	var pausedAt *time.Time
	if err := tx.QueryRow(ctx,
		`select status, paused_at from agent_update_rollouts where id = $1 for update`, id).Scan(&status, &pausedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoAgentUpdate
		}
		return err
	}
	switch status {
	case "rolling":
		return ErrAgentUpdateNotPaused
	case "paused":
	default:
		return ErrNoAgentUpdate
	}
	extra := 0
	if pausedAt != nil && now.After(*pausedAt) {
		extra = int(now.Sub(*pausedAt).Seconds())
	}
	_, err := tx.Exec(ctx, `
		update agent_update_rollouts
		set status = 'rolling', paused_at = null, pause_reason = null,
		    paused_seconds = paused_seconds + $2
		where id = $1`, id, extra)
	return err
}
