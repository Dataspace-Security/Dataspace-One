package patch

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Approved scope: the approvers approve a deployment for the endpoints in its
// ring groups at that moment. When the last approval activates it, that
// endpoint set is fixed (in_scope true) and targets are only ever created for
// those endpoints. An endpoint that joins a ring group later is recorded once
// as excluded (in_scope false) so an operator can create a new, separately
// approved deployment for it. Ported from internal/patch/store/deploy_scope.go.

// ScopeExcludedDetail is why an endpoint got no target although it is in one
// of the deployment's ring groups now.
const ScopeExcludedDetail = "joined the ring groups after the deployment was approved; create a new deployment to include it"

// scopeCandidates returns the endpoints d would cover now: not retired and in
// one of its ring groups (any ring).
func scopeCandidates(ctx context.Context, tx pgx.Tx, d Deployment) ([]string, error) {
	eps, err := listEndpoints(ctx, tx)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, e := range eps {
		if e.RetiredAt == "" && ringFor(d.Rings, e.ringGroups(), e.EndpointID) >= 0 {
			ids = append(ids, e.EndpointID)
		}
	}
	return ids, nil
}

// fixScope records d's approved endpoint set at activation and returns its size.
func (s *Service) fixScope(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment) (int, error) {
	ids, err := scopeCandidates(ctx, tx, d)
	if err != nil {
		return 0, err
	}
	now := s.nowStr()
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `
			insert into patch_deployment_scope (tenant_id, deployment_id, endpoint_id, in_scope, at)
			values ($1, $2, $3, true, $4)
			on conflict (tenant_id, deployment_id, endpoint_id) do update set in_scope = true, at = excluded.at`,
			tenantID, d.DeploymentID, id, now); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `update patch_deployments set scope_at = $2 where deployment_id = $1`, d.DeploymentID, now); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// inScope reports whether endpointID is in d's approved endpoint set.
func inScope(ctx context.Context, tx pgx.Tx, depID, endpointID string) (bool, error) {
	var in bool
	err := tx.QueryRow(ctx, `select in_scope from patch_deployment_scope where deployment_id = $1 and endpoint_id = $2`, depID, endpointID).Scan(&in)
	if noRows(err) {
		return false, nil
	}
	return in, err
}

// excludeFromScope records (once) that e joined d's ring groups after approval
// and gets no target.
func (s *Service) excludeFromScope(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment, e Endpoint, ring int) error {
	tag, err := tx.Exec(ctx, `
		insert into patch_deployment_scope (tenant_id, deployment_id, endpoint_id, in_scope, at)
		values ($1, $2, $3, false, $4)
		on conflict (tenant_id, deployment_id, endpoint_id) do nothing`,
		tenantID, d.DeploymentID, e.EndpointID, s.nowStr())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil // already recorded
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.scope_excluded", ObjectType: "deployment", ObjectID: d.DeploymentID, PackageID: d.PackageID,
		Details: map[string]any{"endpoint_id": e.EndpointID, "hostname": e.Hostname, "groups": e.Groups, "ring": ring, "ring_name": d.Rings[ring].Name,
			"operation": d.Operation, "reason": ScopeExcludedDetail}})
}

// fillScope sets the approved and excluded endpoint counts of d.
func fillScope(ctx context.Context, tx pgx.Tx, d *Deployment) error {
	return tx.QueryRow(ctx, `
		select coalesce(sum(case when in_scope then 1 else 0 end),0),
		       coalesce(sum(case when in_scope then 0 else 1 end),0)
		from patch_deployment_scope where deployment_id = $1`, d.DeploymentID).
		Scan(&d.ScopeEndpoints, &d.ScopeExcluded)
}

// overlappingDeployment refuses n when a deployment of the same package and
// operation (waiting, active or paused) already covers a machine n would cover.
func (s *Service) overlappingDeployment(ctx context.Context, tx pgx.Tx, n NewDeployment) error {
	rows, err := tx.Query(ctx, `
		select `+depCols+` from patch_deployments
		where package_id = $1 and operation = $2 and state in ('pending_approval','active','paused')
		order by created_at`, n.PackageID, n.Operation)
	if err != nil {
		return err
	}
	var others []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			rows.Close()
			return err
		}
		others = append(others, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(others) == 0 {
		return err
	}
	mine, err := scopeCandidates(ctx, tx, Deployment{NewDeployment: n})
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, id := range mine {
		want[id] = true
	}
	for _, o := range others {
		var covered []string
		if o.State == "pending_approval" {
			if covered, err = scopeCandidates(ctx, tx, o); err != nil {
				return err
			}
		} else {
			r, err := tx.Query(ctx, `
				select endpoint_id from patch_deployment_scope where deployment_id = $1 and in_scope = true
				union select endpoint_id from patch_targets where deployment_id = $1`, o.DeploymentID)
			if err != nil {
				return err
			}
			for r.Next() {
				var id string
				if err := r.Scan(&id); err != nil {
					r.Close()
					return err
				}
				covered = append(covered, id)
			}
			r.Close()
			if err := r.Err(); err != nil {
				return err
			}
		}
		both := 0
		for _, id := range covered {
			if want[id] {
				both++
			}
		}
		if both > 0 {
			return errf(ErrConflict, "deployment %s (%q, %s) of this package already covers %d of these machines; deploy to other machines, wait for it to finish, or cancel it first",
				o.DeploymentID, o.Name, o.State, both)
		}
	}
	return nil
}
