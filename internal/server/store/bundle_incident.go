package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BundleIncidentRule is what one published bundle compiled for one policy,
// as far as opening incidents goes.
type BundleIncidentRule struct {
	// Verdict is the compiled verdict: after any stage was applied.
	Verdict string
	// CreateIncident is the compiled action.create_incident.
	CreateIncident bool
	// Staged is true when the policy shipped under a simulate or notify
	// stage rather than enforcing.
	Staged bool
}

// BundleIncidentRules reads, from one published bundle's manifest, each
// policy's compiled verdict, create_incident and whether it was staged.
//
// honoured is the bundle's cutover marker (migration 0124); found is false
// when the tenant has no bundle with that version. The rules are read only
// for an honoured bundle -- nobody acts on the others -- and a policy whose
// compiled rule has no create_incident is left out, so the caller falls back
// for it rather than reading a missing value as false.
//
// A published bundle is never updated (0004 revokes UPDATE), so the answer
// for a (tenant, version) never changes and a caller may keep it.
func (db *DB) BundleIncidentRules(ctx context.Context, tenantID uuid.UUID, version int64) (
	honoured, found bool, rules map[uuid.UUID]BundleIncidentRule, err error) {

	rules = map[uuid.UUID]BundleIncidentRule{}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select b.honours_create_incident, p.id, p.verdict, p.create_incident, p.staged
			from policy_bundles b
			left join lateral (
			    select e ->> 'id'                                        as id,
			           coalesce(e #>> '{rule,action,verdict}', '')       as verdict,
			           (e #>> '{rule,action,create_incident}')::boolean  as create_incident,
			           coalesce(e #>> '{rule,stage}', '') <> ''          as staged
			    from jsonb_array_elements(
			             case when b.honours_create_incident
			                   and jsonb_typeof(b.manifest -> 'policies') = 'array'
			                  then b.manifest -> 'policies'
			                  else '[]'::jsonb end) e
			    where jsonb_typeof(e #> '{rule,action,create_incident}') = 'boolean'
			) p on true
			where b.version = $1`, version)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				h                bool
				id, verdict      *string
				create, isStaged *bool
			)
			if err := rows.Scan(&h, &id, &verdict, &create, &isStaged); err != nil {
				return err
			}
			found, honoured = true, h
			if id == nil || verdict == nil || create == nil || isStaged == nil {
				continue // the bundle row with no policies to report
			}
			pid, err := uuid.Parse(*id)
			if err != nil {
				continue
			}
			rules[pid] = BundleIncidentRule{Verdict: *verdict, CreateIncident: *create, Staged: *isStaged}
		}
		return rows.Err()
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return false, false, nil, err
	}
	return honoured, found, rules, nil
}
