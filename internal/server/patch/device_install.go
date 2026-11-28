package patch

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Installing one package on one device (gaps-p7, D3-4: Device 360's
// "Install now"). There is no shortcut around the deployment rules: either
// the device already holds the package staged for an active, approved
// deployment, and this is that deployment's install trigger scoped to the
// one device; or a new deployment is created whose only ring is this device,
// and it waits for the same approvals any deployment does.

// StagedOnDevice returns the active deployment of packageID that holds a
// staged (or deferred) target on endpointID, or "" when none does.
func (s *Service) StagedOnDevice(ctx context.Context, tenantID uuid.UUID, endpointID, packageID string) (string, error) {
	var dep string
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select t.deployment_id from patch_targets t
			join patch_deployments d on d.tenant_id = t.tenant_id and d.deployment_id = t.deployment_id
			where t.endpoint_id = $1 and t.package_id = $2 and d.state = 'active' and d.operation = 'install'
			  and t.state in ('staged', 'downloaded', 'deferred')
			order by d.created_at desc limit 1`, endpointID, packageID).Scan(&dep)
		if noRows(err) {
			return nil
		}
		return err
	})
	return dep, err
}

// DeviceDeploymentName is the name a single-device deployment gets.
func DeviceDeploymentName(title, hostname string) string {
	name := "Install " + strings.TrimSpace(title) + " on " + strings.TrimSpace(hostname)
	if len(name) > 200 {
		// Cut at a byte count, then drop a character the cut split.
		name = strings.ToValidUTF8(name[:200], "")
	}
	return name
}

// CreateDeviceDeployment creates a deployment of packageID whose only ring is
// one device. It waits for approval like every deployment (the tenant's
// required approvals, separation of duties), and the service refuses it when
// another waiting or running deployment of the package already covers the
// device. reason is the justification on the deployment and in its audit
// row.
func (s *Service) CreateDeviceDeployment(ctx context.Context, tenantID uuid.UUID, actor, endpointID, hostname, packageID, reason string) (Deployment, error) {
	if err := requireReason(reason); err != nil {
		return Deployment{}, err
	}
	var title string
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, packageID)
		if err != nil {
			return err
		}
		title = p.Title
		if title == "" {
			title = p.PackageID
		}
		return nil
	})
	if err != nil {
		return Deployment{}, err
	}
	return s.CreateDeployment(ctx, tenantID, actor, NewDeployment{
		PackageID:     packageID,
		Name:          DeviceDeploymentName(title, hostname),
		Rings:         []Ring{{Name: hostname, Groups: []string{"endpoint:" + endpointID}}},
		RingMode:      RingModeGroups,
		Justification: reason,
		// "Install now": the device need not wait for its maintenance
		// window once the deployment is approved.
		IgnoreWindows: true,
		// An administrator asked for it on this one device, so the person
		// at it is not offered a deferral.
		AdminOnly: true,
	})
}
