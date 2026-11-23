package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoPolicy is a stage change for a policy that does not exist.
var ErrNoPolicy = errors.New("store: no such policy")

// SetPolicyStage moves a policy to a stage (0094) and returns the stage it
// was at. Moving to the stage it is already at changes nothing, including
// when its evidence starts.
func (db *DB) SetPolicyStage(ctx context.Context, tenantID, policyID uuid.UUID, stage string, at time.Time) (string, error) {
	var before string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select stage from policies where id = $1 for update`, policyID).Scan(&before); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoPolicy
			}
			return err
		}
		if before == stage {
			return nil
		}
		_, err := tx.Exec(ctx, `
			update policies set stage = $2, stage_changed_at = $3, updated_at = $3
			where id = $1`, policyID, stage, at)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store: set policy stage: %w", err)
	}
	return before, nil
}

// StageEvidence is what a policy has done since it reached its current
// stage on devices: the numbers someone reads before moving it on.
type StageEvidence struct {
	PolicyID uuid.UUID `json:"policy_id"`
	Stage    string    `json:"stage"`
	// ChangedAt is when the stage was set; nil for a policy that has been
	// enforcing since before stages existed.
	ChangedAt *time.Time `json:"changed_at,omitempty"`
	// LiveSince is when the first bundle cut after that change was
	// published: the evidence window starts there, since nothing on a
	// device changed before it. Nil when not yet published.
	LiveSince *time.Time `json:"live_since,omitempty"`
	Matched   int64      `json:"matched"`
	Devices   int64      `json:"devices"`
	Users     int64      `json:"users"`
	// Overrides are prompts a user went past (justification or approval);
	// Declined are prompts a user turned back from.
	Overrides int64 `json:"overrides"`
	Declined  int64 `json:"declined"`
	Incidents int64 `json:"incidents"`
	// LastMatched is the newest event in the window.
	LastMatched *time.Time `json:"last_matched,omitempty"`
}

// PolicyStageEvidence returns the evidence for every policy in the tenant.
//
// Events are counted by the policy that decided them, so a policy that
// matched alongside a stricter one is not credited with that event: the
// numbers are a floor, not an exact count of every match.
func (db *DB) PolicyStageEvidence(ctx context.Context, tenantID uuid.UUID) ([]StageEvidence, error) {
	var out []StageEvidence
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with live as (
				select p.id, p.stage, p.stage_changed_at,
				       case when p.stage_changed_at is null then null
				            else (select min(b.compiled_at) from policy_bundles b
				                  where b.compiled_at >= p.stage_changed_at) end as live_since
				from policies p
			)
			select l.id, l.stage, l.stage_changed_at, l.live_since,
			       count(e.id),
			       count(distinct e.device_id),
			       count(distinct e.actor_user),
			       count(e.id) filter (where coalesce(e.justification, '') <> '' or e.approved),
			       count(e.id) filter (where e.justification_declined),
			       (select count(*) from incidents i
			        where i.policy_id = l.id
			          and (l.live_since is not null and i.first_seen >= l.live_since)),
			       max(e.occurred_at)
			from live l
			left join events e
			  on e.policy_id = l.id
			 and l.live_since is not null
			 and e.occurred_at >= l.live_since
			group by l.id, l.stage, l.stage_changed_at, l.live_since`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ev StageEvidence
			if err := rows.Scan(&ev.PolicyID, &ev.Stage, &ev.ChangedAt, &ev.LiveSince,
				&ev.Matched, &ev.Devices, &ev.Users, &ev.Overrides, &ev.Declined,
				&ev.Incidents, &ev.LastMatched); err != nil {
				return err
			}
			out = append(out, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: policy stage evidence: %w", err)
	}
	return out, nil
}

// PolicyAsCode is one policy with everything policies-as-code carries: its
// settings, stage and the document of its current version.
type PolicyAsCode struct {
	ID        uuid.UUID
	Name      string
	Severity  string
	EvalOrder int
	Enabled   bool
	Stage     string
	Version   int
	Document  []byte
}

// PoliciesAsCode lists every policy, enabled or not, in evaluation order.
func (db *DB) PoliciesAsCode(ctx context.Context, tenantID uuid.UUID) ([]PolicyAsCode, error) {
	var out []PolicyAsCode
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select p.id, p.name, p.severity, p.eval_order, p.enabled, p.stage,
			       p.current_version, coalesce(pv.document, '{}'::jsonb)
			from policies p
			left join policy_versions pv
			  on pv.policy_id = p.id and pv.version = p.current_version
			order by p.eval_order, p.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PolicyAsCode
			if err := rows.Scan(&p.ID, &p.Name, &p.Severity, &p.EvalOrder, &p.Enabled,
				&p.Stage, &p.Version, &p.Document); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: policies as code: %w", err)
	}
	return out, nil
}
