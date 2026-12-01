package patch

import (
	"context"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BlockResult is what the console shows after Block.
type BlockResult struct {
	PackageID            string `json:"package_id"`
	Blocked              bool   `json:"blocked"`
	RollbackDeploymentID string `json:"rollback_deployment_id,omitempty"`
	Note                 string `json:"note,omitempty"`
}

// Block is one row of the kill switch.
type Block struct {
	PackageID string `json:"package_id"`
	Reason    string `json:"reason"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

// BlockPackage stops install and repair of a package. Open assignments that
// have not started installing are cancelled. When uninstall is set, those
// deployments are cancelled and a rollback deployment is opened for approval.
func (s *Service) BlockPackage(ctx context.Context, tenantID uuid.UUID, actor, packageID, reason string, uninstall bool) (BlockResult, error) {
	packageID = strings.TrimSpace(packageID)
	reason = strings.TrimSpace(reason)
	if packageID == "" || reason == "" || len(reason) > 500 {
		return BlockResult{}, errf(ErrInvalid, "a package id and a reason (at most 500 characters) are required")
	}
	var out BlockResult
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, packageID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_blocklist (tenant_id, package_id, reason, created_by, created_at)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id, package_id) do update set
				reason = excluded.reason, created_by = excluded.created_by, created_at = excluded.created_at`,
			tenantID, packageID, reason, actor, s.now().UTC()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update patch_targets set state = 'cancelled', detail = 'package blocked', updated_at = $2
			where package_id = $1
			  and state in ('pending','assigned','downloading','staged','deferred','downloaded')
			  and deployment_id in (
			    select deployment_id from patch_deployments where package_id = $1 and operation <> 'rollback')`,
			packageID, s.nowStr()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.blocked", ObjectType: "package", ObjectID: packageID,
			PackageID: packageID, Details: map[string]any{"reason": reason, "uninstall": uninstall}}); err != nil {
			return err
		}
		out = BlockResult{PackageID: packageID, Blocked: true}
		if !uninstall {
			return nil
		}
		if why := RollbackUnsupported(p); why != "" {
			out.Note = "Blocked. This package cannot be rolled back: " + why
			return nil
		}
		if _, err := tx.Exec(ctx, `
			update patch_deployments set state = 'cancelled', state_reason = $2, updated_at = $3
			where package_id = $1 and operation <> 'rollback' and state in ('pending_approval','active','paused')`,
			packageID, truncate("blocked: "+reason, 200), s.nowStr()); err != nil {
			return err
		}
		name := p.Title
		if name == "" {
			name = packageID
		}
		if len(name) > 60 {
			name = name[:60]
		}
		n := NewDeployment{
			Name: name + " removal", PackageID: packageID, Operation: "rollback",
			RingMode: RingModeFleet, Speed: "emergency", AdminOnly: true,
			Justification: reason, MaxFailurePct: 10, MaxRetries: 3, RebootPolicy: "never",
		}
		if err := n.validate(); err != nil {
			out.Note = "Blocked. The removal deployment was not opened: " + err.Error()
			return nil
		}
		d, err := s.createDeploymentTx(ctx, tx, tenantID, actor, n)
		if err != nil {
			out.Note = "Blocked. The removal deployment was not opened: " + err.Error()
			return nil
		}
		out.RollbackDeploymentID = d.DeploymentID
		out.Note = "Blocked. A removal is waiting for approval."
		return nil
	})
	if err != nil {
		return BlockResult{}, err
	}
	s.emitAlert(ctx, tenantID, "patch.package_blocked", "A package was blocked",
		packageID+" will not be installed. "+out.Note, "/patches")
	return out, nil
}

// UnblockPackage removes the kill switch. It does not resume assignments that
// were cancelled when the package was blocked.
func (s *Service) UnblockPackage(ctx context.Context, tenantID uuid.UUID, actor, packageID string) error {
	packageID = strings.TrimSpace(packageID)
	if packageID == "" {
		return errf(ErrInvalid, "package id required")
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from patch_blocklist where package_id = $1`, packageID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrNotFound, "package %s is not blocked", packageID)
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.unblocked", ObjectType: "package",
			ObjectID: packageID, PackageID: packageID})
	})
}

// Blocks lists the kill switch.
func (s *Service) Blocks(ctx context.Context, tenantID uuid.UUID) ([]Block, error) {
	var out []Block
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select package_id, reason, created_by, created_at::text from patch_blocklist order by created_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b Block
			if err := rows.Scan(&b.PackageID, &b.Reason, &b.CreatedBy, &b.CreatedAt); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	if out == nil {
		out = []Block{}
	}
	return out, err
}

func packageBlocked(ctx context.Context, tx pgx.Tx, packageID string) (bool, error) {
	var blocked bool
	err := tx.QueryRow(ctx, `select exists(select 1 from patch_blocklist where package_id = $1)`, packageID).Scan(&blocked)
	return blocked, err
}

func blockedPackageIDs(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `select package_id from patch_blocklist order by package_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// skipBlocked reports whether dispatch must leave this target pending.
// Rollback of a blocked package is how it gets removed, so that still goes out.
func (s *Service) skipBlocked(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, packageID, depID string, told *bool) (bool, error) {
	blocked, err := packageBlocked(ctx, tx, packageID)
	if err != nil || !blocked {
		return false, err
	}
	var operation string
	if err := tx.QueryRow(ctx, `select operation from patch_deployments where deployment_id = $1`, depID).Scan(&operation); err != nil {
		return false, err
	}
	if operation == "rollback" {
		return false, nil
	}
	slog.Warn("patch dispatch skipped a blocked package", "package", packageID, "deployment", depID)
	if told != nil && !*told {
		s.emitAlertOnce(ctx, tenantID, "patch.package_blocked",
			"A blocked package was not dispatched",
			"An install of a blocked package is still queued. It will not be sent.",
			"/patches")
		*told = true
	}
	return true, nil
}
