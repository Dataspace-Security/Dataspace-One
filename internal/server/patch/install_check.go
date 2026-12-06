package patch

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// InstallAllowed checks the workspace halt and assignment in one current
// database snapshot. This is separate from sync: syncing may lag a local
// download, and a previously successful sync cannot authorize a future start.
func (s *Service) InstallAllowed(ctx context.Context, tenantID, deviceID uuid.UUID, deploymentID, packageID string) (bool, error) {
	var allowed bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select not exists (select 1 from patch_install_halt) and exists (
				select 1
				from patch_targets t
				join patch_deployments d using (tenant_id, deployment_id)
				join patch_packages p on p.tenant_id = t.tenant_id and p.package_id = t.package_id
				where t.deployment_id = $1 and t.endpoint_id = $2 and t.package_id = $3
				  and t.state in ('assigned','downloading','staged','downloaded','deferred')
				  and d.state = 'active'
				  and (p.state = 'approved' or (d.operation = 'rollback' and p.state = 'revoked'))
				  and (d.operation = 'rollback' or not exists (
					select 1 from patch_blocklist b where b.tenant_id = t.tenant_id and b.package_id = t.package_id
				  ))
			)`, deploymentID, deviceID.String(), packageID).Scan(&allowed)
	})
	return allowed && err == nil, err
}
