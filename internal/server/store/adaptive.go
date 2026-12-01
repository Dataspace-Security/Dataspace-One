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

// Risk-adaptive DLP (migration 0100): a watchlist that holds a device group
// under a stricter verdict for chosen policies until a date, and
// stricter-on-repeat, which blocks one rule for one user for a day once their
// justified overrides of it reach a threshold. Both are off until an owner
// turns them on. Neither stores anything about a person beyond the user ref
// events already carry.

// DefaultStrictRepeatThreshold is the threshold before an owner chooses one.
const DefaultStrictRepeatThreshold = 3

// MaxStrictRepeatThreshold bounds the threshold (the column check agrees).
const MaxStrictRepeatThreshold = 20

// StrictRepeatWindow is both how far back justified overrides are counted and
// how long the resulting block lasts.
const StrictRepeatWindow = 24 * time.Hour

// MaxWatchDays bounds a watch's window. A watch is a time-boxed measure; one
// meant to last longer than this is a policy, and belongs in the editor.
const MaxWatchDays = 180

var (
	ErrThresholdRange = errors.New("store: strict-repeat threshold must be between 1 and 20")
	// ErrWatchEnded is a revoke of a watch already revoked or past its end.
	ErrWatchEnded = errors.New("store: the watch has already ended")
	// ErrEscalationEnded is a lift of a block already lifted or expired.
	ErrEscalationEnded = errors.New("store: the block has already ended")
)

// AdaptiveSettings is the tenant's risk-adaptive configuration.
type AdaptiveSettings struct {
	WatchlistEnabled      bool       `json:"watchlist_enabled"`
	StrictRepeatEnabled   bool       `json:"strict_repeat_enabled"`
	StrictRepeatThreshold int        `json:"strict_repeat_threshold"`
	UpdatedAt             *time.Time `json:"updated_at,omitempty"`
}

// AdaptiveSettings returns the tenant's settings, or the defaults (both off)
// when it has not chosen any.
func (db *DB) AdaptiveSettings(ctx context.Context, tenantID uuid.UUID) (AdaptiveSettings, error) {
	s := AdaptiveSettings{StrictRepeatThreshold: DefaultStrictRepeatThreshold}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `
			select watchlist_enabled, strict_repeat_enabled, strict_repeat_threshold, updated_at
			from adaptive_settings`).Scan(&s.WatchlistEnabled, &s.StrictRepeatEnabled,
			&s.StrictRepeatThreshold, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			s.UpdatedAt = &at
		}
		return err
	})
	if err != nil {
		return AdaptiveSettings{}, fmt.Errorf("store: adaptive settings: %w", err)
	}
	return s, nil
}

// SetAdaptiveSettings stores the tenant's switches and threshold.
// SetAdaptiveSettingsTx applies the settings inside a transaction the caller
// holds, so the change and its audit row commit together. SetAdaptiveSettings
// is the one-transaction form.
func (db *DB) SetAdaptiveSettingsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, s AdaptiveSettings, by *uuid.UUID, now time.Time) error {
	if s.StrictRepeatThreshold < 1 || s.StrictRepeatThreshold > MaxStrictRepeatThreshold {
		return ErrThresholdRange
	}
	_, err := tx.Exec(ctx, `
		insert into adaptive_settings (tenant_id, watchlist_enabled, strict_repeat_enabled,
		                               strict_repeat_threshold, updated_by, updated_at)
		values ($1, $2, $3, $4, $5, $6)
		on conflict (tenant_id) do update
		set watchlist_enabled = excluded.watchlist_enabled,
		    strict_repeat_enabled = excluded.strict_repeat_enabled,
		    strict_repeat_threshold = excluded.strict_repeat_threshold,
		    updated_by = excluded.updated_by,
		    updated_at = excluded.updated_at`,
		tenantID, s.WatchlistEnabled, s.StrictRepeatEnabled, s.StrictRepeatThreshold, by, now)
	return err
}

func (db *DB) SetAdaptiveSettings(ctx context.Context, tenantID uuid.UUID, s AdaptiveSettings, by *uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.SetAdaptiveSettingsTx(ctx, tx, tenantID, s, by, now)
	})
}

// TenantsWithStrictRepeat lists every tenant that has stricter-on-repeat
// switched on, for the sweep. Cross-tenant by design, like
// TenantsWithLiveDevices: ids and nothing else.
func (db *DB) TenantsWithStrictRepeat(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select tenant_id from adaptive_settings where strict_repeat_enabled`)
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

// --- Watchlist --------------------------------------------------------------

// WatchRule is one policy a watch holds at a stricter verdict.
type WatchRule struct {
	PolicyID uuid.UUID `json:"policy_id"`
	Verdict  string    `json:"verdict"`
}

// Watch is one watched device group.
type Watch struct {
	ID            uuid.UUID   `json:"id"`
	DeviceGroupID uuid.UUID   `json:"device_group_id"`
	GroupName     string      `json:"group_name"`
	Label         string      `json:"label"`
	Rules         []WatchRule `json:"rules"`
	Until         time.Time   `json:"until"`
	CreatedBy     *uuid.UUID  `json:"created_by,omitempty"`
	CreatedAt     time.Time   `json:"created_at"`
	RevokedBy     *uuid.UUID  `json:"revoked_by,omitempty"`
	RevokedAt     *time.Time  `json:"revoked_at,omitempty"`
}

// LiveAt reports whether the watch is in force at t.
func (w Watch) LiveAt(t time.Time) bool {
	return w.RevokedAt == nil && t.Before(w.Until)
}

const watchColumns = `w.id, w.device_group_id, coalesce(g.name, ''), w.label, w.rules, w.until_at,
       w.created_by, w.created_at, w.revoked_by, w.revoked_at`

func scanWatch(row pgx.Row) (Watch, error) {
	var w Watch
	var rules []byte
	if err := row.Scan(&w.ID, &w.DeviceGroupID, &w.GroupName, &w.Label, &rules, &w.Until,
		&w.CreatedBy, &w.CreatedAt, &w.RevokedBy, &w.RevokedAt); err != nil {
		return Watch{}, err
	}
	if err := json.Unmarshal(rules, &w.Rules); err != nil {
		return Watch{}, fmt.Errorf("watch %s rules: %w", w.ID, err)
	}
	if w.Rules == nil {
		w.Rules = []WatchRule{}
	}
	return w, nil
}

// CreateWatch stores a new watch. The caller has validated the rules.
// CreateWatchTx inserts the watch inside a transaction the caller holds, so
// the watch and the audit row that records it commit together. CreateWatch is
// the one-transaction form.
func (db *DB) CreateWatchTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, w Watch) (Watch, error) {
	w.ID = NewID()
	rules, err := json.Marshal(w.Rules)
	if err != nil {
		return Watch{}, err
	}
	if _, err := tx.Exec(ctx, `
		insert into adaptive_watchlist (id, tenant_id, device_group_id, label, rules, until_at, created_by)
		values ($1, $2, $3, $4, $5::jsonb, $6, $7)`,
		w.ID, tenantID, w.DeviceGroupID, w.Label, string(rules), w.Until, w.CreatedBy); err != nil {
		return Watch{}, err
	}
	w, err = scanWatch(tx.QueryRow(ctx, `
		select `+watchColumns+`
		from adaptive_watchlist w
		left join device_groups g on g.id = w.device_group_id
		where w.id = $1`, w.ID))
	if err != nil {
		return Watch{}, err
	}
	return w, nil
}

func (db *DB) CreateWatch(ctx context.Context, tenantID uuid.UUID, w Watch) (Watch, error) {
	var out Watch
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = db.CreateWatchTx(ctx, tx, tenantID, w)
		return err
	})
	if err != nil {
		return Watch{}, fmt.Errorf("store: create watch: %w", err)
	}
	return out, nil
}

// ListWatches returns every watch that is live at now or ended within the
// last week, newest first: the console's list.
func (db *DB) ListWatches(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]Watch, error) {
	return db.watches(ctx, tenantID, `
		where coalesce(w.revoked_at, w.until_at) > $1
		order by w.created_at desc`, now.Add(-7*24*time.Hour))
}

// LiveWatches returns the watches in force at now: what compilation ships.
func (db *DB) LiveWatches(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]Watch, error) {
	return db.watches(ctx, tenantID, `
		where w.revoked_at is null and w.until_at > $1
		order by w.created_at, w.id`, now)
}

func (db *DB) watches(ctx context.Context, tenantID uuid.UUID, tail string, at time.Time) ([]Watch, error) {
	out := []Watch{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+watchColumns+`
			from adaptive_watchlist w
			left join device_groups g on g.id = w.device_group_id
			`+tail, at)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w, err := scanWatch(rows)
			if err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: watches: %w", err)
	}
	return out, nil
}

// RevokeWatch ends a watch now. pgx.ErrNoRows for an unknown (or another
// tenant's) watch, ErrWatchEnded for one that has already ended.
// RevokeWatchTx revokes the watch inside a transaction the caller holds, so
// the revocation and its audit row commit together. RevokeWatch is the
// one-transaction form.
func (db *DB) RevokeWatchTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, by *uuid.UUID, now time.Time) (Watch, error) {
	var w Watch
	var err error
	w, err = scanWatch(tx.QueryRow(ctx, `
		select `+watchColumns+`
		from adaptive_watchlist w
		left join device_groups g on g.id = w.device_group_id
		where w.id = $1
		for update of w`, id))
	if err != nil {
		return Watch{}, err
	}
	if !w.LiveAt(now) {
		return Watch{}, ErrWatchEnded
	}
	if _, err := tx.Exec(ctx, `
		update adaptive_watchlist set revoked_at = $2, revoked_by = $3 where id = $1`,
		id, now, by); err != nil {
		return Watch{}, err
	}
	w.RevokedAt, w.RevokedBy = &now, by
	return w, nil
}

func (db *DB) RevokeWatch(ctx context.Context, tenantID, id uuid.UUID, by *uuid.UUID, now time.Time) (Watch, error) {
	var out Watch
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = db.RevokeWatchTx(ctx, tx, id, by, now)
		return err
	})
	return out, err
}

// GroupDeviceIDs lists the devices in a group that are still in the fleet.
func (db *DB) GroupDeviceIDs(ctx context.Context, tenantID, groupID uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from devices
			where device_group_id = $1 and retired_at is null
			order by id`, groupID)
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

// --- Stricter-on-repeat -----------------------------------------------------

// Escalation is one 24-hour block of one rule for one user.
type Escalation struct {
	ID           uuid.UUID  `json:"id"`
	PolicyID     uuid.UUID  `json:"policy_id"`
	PolicyName   string     `json:"policy_name"`
	ActorUser    string     `json:"actor_user"`
	TriggerCount int        `json:"trigger_count"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LiftedAt     *time.Time `json:"lifted_at,omitempty"`
	LiftedBy     *uuid.UUID `json:"lifted_by,omitempty"`
}

// LiveAt reports whether the block is in force at t.
func (e Escalation) LiveAt(t time.Time) bool { return t.Before(e.ExpiresAt) }

const escalationColumns = `e.id, e.policy_id, coalesce(p.name, ''), e.actor_user, e.trigger_count,
       e.created_at, e.expires_at, e.lifted_at, e.lifted_by`

func scanEscalation(row pgx.Row) (Escalation, error) {
	var e Escalation
	err := row.Scan(&e.ID, &e.PolicyID, &e.PolicyName, &e.ActorUser, &e.TriggerCount,
		&e.CreatedAt, &e.ExpiresAt, &e.LiftedAt, &e.LiftedBy)
	return e, err
}

// RepeatCandidate is a (policy, user) pair whose justified overrides reached
// the threshold and that is not already blocked.
type RepeatCandidate struct {
	PolicyID  uuid.UUID
	ActorUser string
	Count     int
}

// RepeatCandidates counts justified overrides -- a justify verdict the user
// answered with a reason, not one they declined -- per (policy, user) over
// the trailing window, and returns the pairs at or over threshold that have
// no block in force.
//
// The count for a pair starts no earlier than the end of its previous block
// (expires_at, which a lift moves to the moment of lifting), so the overrides
// that opened one block can never open the next.
//
// Everything counted is already in events: verdict, justification,
// justification_declined, policy_id and actor_user. Nothing is collected for
// this.
//
// Placeholder actors do not count. An erased person's events all read
// "[erased]" for actor_user (EraseSubjectData, erasedPlaceholder), and a
// tenant whose pseudonym key cannot be resolved shows the recorded reference
// as people.Hidden ("User (hidden)"). Both are records that a person's name
// was removed from or hidden, not a person overriding anything: accumulating
// a threshold of "[erased]" overrides would open a block against a
// placeholder that names nobody, and re-block on "User (hidden)" would put a
// block on a label no single person owns. The count excludes both in SQL,
// like the empty actor it already excludes.

// hiddenPseudonymPlaceholder is people.Hidden, repeated here: store cannot
// import people (people imports store), and a display placeholder the count
// must not treat as a person cannot live in a package that already depends
// on it. Keep it in step if people.Hidden changes.
const hiddenPseudonymPlaceholder = "User (hidden)"

func (db *DB) RepeatCandidates(ctx context.Context, tenantID uuid.UUID, threshold int, now time.Time) ([]RepeatCandidate, error) {
	if threshold < 1 {
		threshold = DefaultStrictRepeatThreshold
	}
	var out []RepeatCandidate
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select ev.policy_id, ev.actor_user, count(*)
			from events ev
			left join adaptive_escalations e
			       on e.policy_id = ev.policy_id and e.actor_user = ev.actor_user
			where ev.verdict = 'justify'
			  and ev.justification is not null
			  and ev.justification <> ''
			  and not ev.justification_declined
			  and ev.policy_id is not null
			  and coalesce(ev.actor_user, '') <> ''
			  and ev.actor_user <> $1
			  and ev.actor_user <> $2
			  and ev.occurred_at > $3
			  and ev.occurred_at <= $4
			  and (e.id is null or ev.occurred_at > e.expires_at)
			  and (e.id is null or e.expires_at <= $4)
			group by ev.policy_id, ev.actor_user
			having count(*) >= $5
			order by ev.policy_id, ev.actor_user`,
			erasedPlaceholder, hiddenPseudonymPlaceholder,
			now.Add(-StrictRepeatWindow), now, threshold)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c RepeatCandidate
			if err := rows.Scan(&c.PolicyID, &c.ActorUser, &c.Count); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: repeat candidates: %w", err)
	}
	return out, nil
}

// OpenEscalation opens (or reopens, once its previous block has ended) the
// block for one pair, lasting StrictRepeatWindow from now. opened is false
// when another sweep got there first or a block is still in force, so the
// caller notifies exactly once per block, on every replica.
func (db *DB) OpenEscalation(ctx context.Context, tenantID uuid.UUID, c RepeatCandidate, now time.Time) (Escalation, bool, error) {
	var e Escalation
	opened := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			insert into adaptive_escalations
			    (id, tenant_id, policy_id, actor_user, trigger_count, created_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, policy_id, actor_user) do update
			set trigger_count = excluded.trigger_count,
			    created_at = excluded.created_at,
			    expires_at = excluded.expires_at,
			    lifted_at = null,
			    lifted_by = null
			where adaptive_escalations.expires_at <= excluded.created_at
			returning id`,
			NewID(), tenantID, c.PolicyID, c.ActorUser, c.Count, now, now.Add(StrictRepeatWindow),
		).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		opened = true
		e, err = scanEscalation(tx.QueryRow(ctx, `
			select `+escalationColumns+`
			from adaptive_escalations e
			left join policies p on p.id = e.policy_id
			where e.id = $1`, id))
		return err
	})
	if err != nil {
		return Escalation{}, false, fmt.Errorf("store: open escalation: %w", err)
	}
	return e, opened, nil
}

// ListEscalations returns blocks in force at now and those that ended in the
// last week, newest first.
func (db *DB) ListEscalations(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]Escalation, error) {
	return db.escalations(ctx, tenantID, `
		where e.expires_at > $1
		order by e.created_at desc`, now.Add(-7*24*time.Hour))
}

// LiveEscalations returns the blocks in force at now: what compilation ships.
func (db *DB) LiveEscalations(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]Escalation, error) {
	return db.escalations(ctx, tenantID, `
		where e.expires_at > $1
		order by e.created_at, e.id`, now)
}

func (db *DB) escalations(ctx context.Context, tenantID uuid.UUID, tail string, at time.Time) ([]Escalation, error) {
	out := []Escalation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+escalationColumns+`
			from adaptive_escalations e
			left join policies p on p.id = e.policy_id
			`+tail, at)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEscalation(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: escalations: %w", err)
	}
	return out, nil
}

// LiftEscalation ends a block now. pgx.ErrNoRows for an unknown (or another
// tenant's) block, ErrEscalationEnded for one that has already ended.
func (db *DB) LiftEscalation(ctx context.Context, tenantID, id uuid.UUID, by *uuid.UUID, now time.Time) (Escalation, error) {
	var e Escalation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		e, err = scanEscalation(tx.QueryRow(ctx, `
			select `+escalationColumns+`
			from adaptive_escalations e
			left join policies p on p.id = e.policy_id
			where e.id = $1
			for update of e`, id))
		if err != nil {
			return err
		}
		if !e.LiveAt(now) {
			return ErrEscalationEnded
		}
		if _, err := tx.Exec(ctx, `
			update adaptive_escalations
			set expires_at = $2, lifted_at = $2, lifted_by = $3
			where id = $1`, id, now, by); err != nil {
			return err
		}
		e.ExpiresAt, e.LiftedAt, e.LiftedBy = now, &now, by
		return nil
	})
	return e, err
}

// PruneEscalations deletes blocks that ended before cutoff. They are history
// only, and the user ref they repeat should not outlive its use.
func (db *DB) PruneEscalations(ctx context.Context, tenantID uuid.UUID, cutoff time.Time) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from adaptive_escalations where expires_at < $1`, cutoff)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// --- Override refresh -------------------------------------------------------

// ServedBundles is what a scope's devices are being served right now.
type ServedBundles struct {
	// Complete is the newest bundle whose rollout reached every ring: what a
	// device in a ring the current rollout has not reached is served.
	Complete *Bundle
	// Rolling is the rollout still moving in the scope, newer than Complete,
	// and RollingBundle its bundle: what devices in reached rings are served.
	Rolling       *Rollout
	RollingBundle *Bundle
	// Halted is true when the scope's newest rollout was halted and nothing
	// has been published over it: the scope is waiting for a person, and an
	// override refresh must not quietly move devices on from it.
	Halted bool
	// Stopped are the superseded rollouts a reached ring is still served
	// (RolloutStatusStopped: no newer served bundle has reached their ring),
	// oldest first, each with its bundle. Between Complete and Rolling in
	// version order, so a refresh re-signs them in that order too.
	Stopped []StoppedBundle
}

// StoppedBundle is a superseded rollout still served at the rings it reached,
// and its bundle.
type StoppedBundle struct {
	Rollout Rollout
	Bundle  Bundle
}

// ServedBundlesInScope reads what a scope serves, payloads included.
func (db *DB) ServedBundlesInScope(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) (ServedBundles, error) {
	var s ServedBundles
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var newestStatus string
		err := tx.QueryRow(ctx, `
			select r.status
			from policy_bundles b
			join policy_rollouts r on r.bundle_id = b.id
			where b.device_group_id is not distinct from $1
			order by b.version desc
			limit 1`, groupID).Scan(&newestStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		s.Halted = newestStatus == "halted"

		var b Bundle
		err = tx.QueryRow(ctx, `
			select b.id, b.tenant_id, b.device_group_id, b.version, b.payload, b.signature,
			       b.signing_key_id, b.policy_count, b.compiled_at, b.honours_create_incident
			from policy_bundles b
			join policy_rollouts r on r.bundle_id = b.id
			where b.device_group_id is not distinct from $1 and r.status = 'complete'
			order by b.version desc
			limit 1`, groupID).Scan(&b.ID, &b.TenantID, &b.DeviceGroupID, &b.Version,
			&b.Payload, &b.Signature, &b.SigningKeyID, &b.PolicyCount, &b.CompiledAt,
			&b.HonoursCreateIncident)
		switch {
		case err == nil:
			s.Complete = &b
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}

		// A superseded rollout no newer served bundle has overtaken at its
		// ring is still what that ring runs (servedStatuses), so a refresh
		// re-signs it too; otherwise the re-signed complete bundle, newer
		// than it, would take those rings back to the complete content.
		rows, err := tx.Query(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			where r.status = 'superseded'
			  and b.device_group_id is not distinct from $1
			  and not exists (
			      select 1 from policy_rollouts nr
			      join policy_bundles nb on nb.id = nr.bundle_id
			      where nb.device_group_id is not distinct from $1
			        and nb.version > b.version
			        and nr.status in `+servedStatuses+`
			        and nr.ring >= r.ring)
			order by b.version`, groupID)
		if err != nil {
			return err
		}
		var stopped []Rollout
		for rows.Next() {
			r, err := scanRollout(rows)
			if err != nil {
				rows.Close()
				return err
			}
			stopped = append(stopped, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range stopped {
			var sb Bundle
			if err := tx.QueryRow(ctx, `
				select id, tenant_id, device_group_id, version, payload, signature,
				       signing_key_id, policy_count, compiled_at, honours_create_incident
				from policy_bundles where id = $1`, r.BundleID).Scan(&sb.ID, &sb.TenantID,
				&sb.DeviceGroupID, &sb.Version, &sb.Payload, &sb.Signature, &sb.SigningKeyID,
				&sb.PolicyCount, &sb.CompiledAt, &sb.HonoursCreateIncident); err != nil {
				return err
			}
			s.Stopped = append(s.Stopped, StoppedBundle{Rollout: r, Bundle: sb})
		}

		r, err := scanRollout(tx.QueryRow(ctx, `
			select `+rolloutColumns+`
			from policy_rollouts r
			join policy_bundles b on b.id = r.bundle_id
			where r.status in `+activeStatuses+`
			  and b.device_group_id is not distinct from $1
			order by b.version desc
			limit 1`, groupID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if s.Complete != nil && r.BundleVersion <= s.Complete.Version {
			return nil
		}
		var rb Bundle
		if err := tx.QueryRow(ctx, `
			select id, tenant_id, device_group_id, version, payload, signature,
			       signing_key_id, policy_count, compiled_at, honours_create_incident
			from policy_bundles where id = $1`, r.BundleID).Scan(&rb.ID, &rb.TenantID,
			&rb.DeviceGroupID, &rb.Version, &rb.Payload, &rb.Signature, &rb.SigningKeyID,
			&rb.PolicyCount, &rb.CompiledAt, &rb.HonoursCreateIncident); err != nil {
			return err
		}
		s.Rolling, s.RollingBundle = &r, &rb
		return nil
	})
	if err != nil {
		return ServedBundles{}, fmt.Errorf("store: served bundles: %w", err)
	}
	return s, nil
}

// RecordOverrideRefresh makes re-signed bundles visible to devices, in one
// transaction so no device is ever offered one without the other.
//
//   - complete, when set, is the re-signed complete content: recorded as
//     already complete, because every ring already runs exactly that rule set
//     and the only difference is the override list.
//   - stopped, each the re-signed content of a superseded rollout still
//     served at the rings it reached (ServedBundles.Stopped): recorded as
//     superseded at the same ring with the same clock, so those rings keep
//     its content. Nothing new reached a ring, so no move is recorded.
//   - rolling, when set, is the re-signed content of from (the rollout still
//     in progress): it takes over from's place -- same ring, soak clock,
//     speed, promotion setting, any hold, and a pause with its stopped soak
//     clock (0279) -- and from is closed as superseded.
//
// complete must have been allocated a lower version than every stopped one,
// and those lower than rolling, in the order they were served: a device in a
// ring the rollout has reached keeps receiving the rolling content (the
// newest it may have), a ring a stopped rollout reached its content, and
// every other device the complete content.
func (db *DB) RecordOverrideRefresh(ctx context.Context, tenantID uuid.UUID, complete *uuid.UUID, stopped []RefreshedStopped, rolling *uuid.UUID, from *Rollout, now time.Time) error {
	if rolling != nil && from == nil {
		return errors.New("store: a refreshed rolling bundle needs the rollout it replaces")
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if complete != nil {
			if _, err := tx.Exec(ctx, `
				insert into policy_rollouts
				    (id, tenant_id, bundle_id, ring, status, started_at, ring_entered_at,
				     completed_at, auto_promote, speed)
				values ($1, $2, $3, $4, 'complete', $5, $5, $5, true, 'standard')`,
				NewID(), tenantID, *complete, int16(MaxRing), now); err != nil {
				return fmt.Errorf("record refreshed complete bundle: %w", err)
			}
		}
		for _, st := range stopped {
			if _, err := tx.Exec(ctx, `
				insert into policy_rollouts
				    (id, tenant_id, bundle_id, ring, status, started_at, ring_entered_at,
				     completed_at, auto_promote, speed, soak_seconds)
				values ($1, $2, $3, $4, 'superseded', $5, $6, $7, $8, $9, $10)`,
				NewID(), tenantID, st.BundleID, st.From.Ring, st.From.StartedAt, st.From.RingEnteredAt,
				now, st.From.AutoPromote, st.From.Speed, st.From.SoakSeconds); err != nil {
				return fmt.Errorf("carry refreshed stopped rollout: %w", err)
			}
		}
		if rolling != nil {
			// Guarded on the status it was read with, not on any status in
			// progress: a pause or a resume in between must not be carried
			// forward as the opposite (ErrRolloutMoved, and the caller
			// re-reads).
			fromStatus := carriedStatus(from.Status)
			tag, err := tx.Exec(ctx, `
				update policy_rollouts set status = 'superseded', completed_at = $2, paused_at = null
				where id = $1 and status = $3`, from.ID, now, fromStatus)
			if err != nil {
				return fmt.Errorf("supersede refreshed rollout: %w", err)
			}
			if tag.RowsAffected() != 1 {
				// It moved on (completed, halted, superseded, paused or
				// resumed) since it was read. The caller re-reads and tries again.
				return ErrRolloutMoved
			}
			if _, err := tx.Exec(ctx, `
				insert into policy_rollouts
				    (id, tenant_id, bundle_id, ring, status, started_at, ring_entered_at,
				     auto_promote, speed, soak_seconds, held_at, held_reason,
				     paused_at, pause_reason, paused_seconds)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
				NewID(), tenantID, *rolling, from.Ring, fromStatus, from.StartedAt, from.RingEnteredAt,
				from.AutoPromote, from.Speed, from.SoakSeconds, from.HeldAt, from.HeldReason,
				from.PausedAt, from.PauseReason, from.PausedSeconds); err != nil {
				return fmt.Errorf("carry refreshed rollout: %w", err)
			}
		}
		return nil
	})
}

// carriedStatus is the status a refreshed rollout carries forward: paused
// stays paused (0279), anything else read as in progress is rolling.
func carriedStatus(status string) string {
	if status == RolloutStatusPaused {
		return RolloutStatusPaused
	}
	return "rolling"
}

// RefreshedStopped is a re-signed bundle standing in for a stopped rollout.
type RefreshedStopped struct {
	BundleID uuid.UUID
	From     Rollout
}

// ErrRolloutMoved is an override refresh that lost a race with the rollout it
// was carrying forward.
var ErrRolloutMoved = errors.New("store: the rollout moved while its bundle was being refreshed")

// DeleteUnrolledBundles removes bundles that were signed for an override
// refresh which then failed to record. A bundle with no rollout is never
// served, but it would still count as its scope's newest and stand in the way
// of a rollback.
func (db *DB) DeleteUnrolledBundles(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			delete from policy_bundles b
			where b.id = any($1)
			  and not exists (select 1 from policy_rollouts r where r.bundle_id = b.id)`, ids)
		return err
	})
}
