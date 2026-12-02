package patch

import (
	"context"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LifecycleExport is the per-package evidence bundle (G-89). It carries the
// catalog record, every deployment with per-endpoint targets, exceptions,
// all related audit events (paged without truncation), and the audit chain
// status at the time of export.
type LifecycleExport struct {
	GeneratedAt string             `json:"generated_at"`
	Package     Package            `json:"package"`
	Deployments []Deployment       `json:"deployments"`
	Targets     []Target           `json:"targets"`
	Exceptions  []PatchException   `json:"exceptions"`
	AuditEvents []store.AuditEntry `json:"audit_events"`
	AuditChain  map[string]any     `json:"audit_chain"`
}

// ExportLifecycle builds a full evidence export for one package.
func (s *Service) ExportLifecycle(ctx context.Context, tenantID uuid.UUID, actor, packageID string) (LifecycleExport, error) {
	var out LifecycleExport
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Package record with approvals.
		p, err := getPackage(ctx, tx, packageID)
		if err != nil {
			return err
		}
		appr, err := loadApprovals(ctx, tx, packageID)
		if err != nil {
			return err
		}
		p.Approvals = appr[packageID]
		if p.Approvals == nil {
			p.Approvals = []Approval{}
		}
		out.Package = p

		// Deployments for this package.
		rows, err := tx.Query(ctx, `select `+depCols+` from patch_deployments where package_id = $1 order by created_at`, packageID)
		if err != nil {
			return err
		}
		var deps []Deployment
		for rows.Next() {
			d, scanErr := scanDeployment(rows)
			if scanErr != nil {
				rows.Close()
				return scanErr
			}
			deps = append(deps, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		out.Deployments = nonNilDeps(deps)

		// Per-endpoint targets for all deployments.
		for _, d := range out.Deployments {
			tgts, tErr := queryTargets(ctx, tx, s.now(), `t.deployment_id = $1`, d.DeploymentID)
			if tErr != nil {
				return tErr
			}
			out.Targets = append(out.Targets, tgts...)
		}
		if out.Targets == nil {
			out.Targets = []Target{}
		}

		// Exceptions for this package.
		excRows, err := tx.Query(ctx, `
			select id, tenant_id, scope, endpoint_id, group_id, package_id, owner, reason, expires_at, reinstall_on_expiry, alerted_at, created_by, created_at
			from patch_exceptions where package_id = $1
			order by expires_at asc`, packageID)
		if err != nil {
			return err
		}
		defer excRows.Close()
		for excRows.Next() {
			e, scanErr := scanException(excRows)
			if scanErr != nil {
				return scanErr
			}
			out.Exceptions = append(out.Exceptions, e)
		}
		if out.Exceptions == nil {
			out.Exceptions = []PatchException{}
		}

		// Audit the export itself.
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "audit.lifecycle_exported", ObjectType: "package", ObjectID: packageID,
			PackageID: packageID,
			Details:   map[string]any{"deployments": len(out.Deployments), "targets": len(out.Targets)},
		})
	})
	if err != nil {
		return out, err
	}

	// Audit events related to the package (paged without truncation).
	const pageSize = 5000
	out.AuditEvents, err = s.allAuditForTarget(ctx, tenantID, packageID, pageSize)
	if err != nil {
		return out, err
	}
	// Also events for the bundle.
	if out.Package.BundleID != "" {
		bundleEvs, bErr := s.allAuditForTarget(ctx, tenantID, out.Package.BundleID, pageSize)
		if bErr != nil {
			return out, bErr
		}
		out.AuditEvents = append(out.AuditEvents, bundleEvs...)
	}
	if out.AuditEvents == nil {
		out.AuditEvents = []store.AuditEntry{}
	}

	// Audit chain status.
	checked, verr := s.db.VerifyAuditChain(ctx, tenantID)
	out.AuditChain = map[string]any{"ok": verr == nil, "count": checked}

	out.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	return out, nil
}

// allAuditForTarget pages through all audit events for a target, oldest
// first, without truncation.
func (s *Service) allAuditForTarget(ctx context.Context, tenantID uuid.UUID, targetID string, pageSize int) ([]store.AuditEntry, error) {
	var out []store.AuditEntry
	f := store.AuditFilter{TargetID: targetID, Limit: pageSize, Ascending: true}
	for {
		page, err := s.db.ListAuditEntries(ctx, tenantID, f)
		if err != nil {
			return out, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
		last := page[len(page)-1].Seq
		f.After = &last
	}
}

func nonNilDeps(ds []Deployment) []Deployment {
	if ds == nil {
		return []Deployment{}
	}
	return ds
}
