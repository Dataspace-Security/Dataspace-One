package patch

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// driftRepairWindow and driftRepairCap bound the auto-repair open rate. A
// persistent removal cause (the user keeps uninstalling, a group policy
// strips the package) would otherwise make drift -> repair -> verified ->
// drift re-open a repair deployment on every check-in, forever.
const (
	driftRepairWindow = 24 * time.Hour
	driftRepairCap    = 3
)

// noteDrift compares verified installs with this inventory. A package that
// is no longer present becomes drifted and is not compliant. When the
// tenant has turned auto-repair on, a repair deployment is opened (or the
// device is added to the one already active). A drifted package that is
// back in inventory returns to verified.
func (s *Service) noteDrift(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, req SyncRequest) error {
	epID := deviceID.String()
	type ref struct{ dep, pkg, op, state string }
	rows, err := tx.Query(ctx, `
		select t.deployment_id, t.package_id, d.operation, t.state
		from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id
		where t.endpoint_id = $1 and t.state in ('verified','drifted')
		  and d.operation in ('install','repair')`, epID)
	if err != nil {
		return err
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.dep, &r.pkg, &r.op, &r.state); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(refs) == 0 {
		return nil
	}
	var osVer string
	var build int
	var arch string
	if err := tx.QueryRow(ctx, `select os_version, build, arch from patch_endpoints where endpoint_id = $1`, epID).Scan(&osVer, &build, &arch); err != nil {
		return err
	}
	facts := osFacts(osVer, build)
	facts.Arch = arch
	auto := false
	if err := tx.QueryRow(ctx, `select auto_repair from patch_settings`).Scan(&auto); err != nil && !noRows(err) {
		return err
	}

	for _, r := range refs {
		p, err := getPackage(ctx, tx, r.pkg)
		if err != nil {
			return err
		}
		sup, err := supersedingKBs(ctx, tx, p.KB)
		if err != nil {
			return err
		}
		present, why, evidence := presentOn(req.Inventory, facts, p, sup)
		if !present {
			intended, err := removalIntended(ctx, tx, epID, r.pkg)
			if err != nil {
				return err
			}
			if intended {
				// A rollback or a block removed this on purpose. That is not
				// drift, and auto-repair must not put it back.
				continue
			}
		}
		switch {
		case r.state == StateVerified && !present:
			tag, err := tx.Exec(ctx, `
				update patch_targets set state = 'drifted', detail = $3, evidence = '', updated_at = $4
				where deployment_id = $1 and endpoint_id = $2 and state = 'verified'`,
				r.dep, epID, truncate("no longer in inventory: "+why, maxDetailLen), s.nowStr())
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:verify", Action: "target.drifted", ObjectType: "target",
				ObjectID: r.dep + "/" + epID, PackageID: r.pkg,
				Details: map[string]any{"deployment": r.dep, "device": epID}}); err != nil {
				return err
			}
			s.emitAlertOnce(ctx, tenantID, "patch.drifted",
				"A verified install is no longer on the device",
				"Inventory no longer shows a package that had been verified. That device is not compliant.",
				"/patches")
			if auto {
				blocked, err := packageBlocked(ctx, tx, r.pkg)
				if err != nil {
					return err
				}
				if !blocked {
					if err := s.queueDriftRepair(ctx, tx, tenantID, epID, p); err != nil {
						slog.Warn("drift repair was not queued", "package", r.pkg, "err", err)
					}
				}
			}
		case r.state == StateDrifted && present:
			if _, err := tx.Exec(ctx, `
				update patch_targets set state = 'verified', detail = $3, evidence = $4, updated_at = $5
				where deployment_id = $1 and endpoint_id = $2 and state = 'drifted'`,
				r.dep, epID, truncate("back in inventory: "+why, maxDetailLen), evidence, s.nowStr()); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:verify", Action: "target.drift_cleared", ObjectType: "target",
				ObjectID: r.dep + "/" + epID, PackageID: r.pkg,
				Details: map[string]any{"deployment": r.dep, "device": epID, "evidence": evidence}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// removalIntended is true when an operator removed the package: it is on
// the block list, or a rollback on this device has already reported the
// removal. Inventory then disagrees with the old install target because
// someone asked it to.
func removalIntended(ctx context.Context, tx pgx.Tx, epID, packageID string) (bool, error) {
	var intended bool
	err := tx.QueryRow(ctx, `
		select exists (
			select 1 from patch_blocklist where package_id = $1
			union all
			select 1 from patch_targets t
			join patch_deployments d on d.deployment_id = t.deployment_id
			where t.endpoint_id = $2 and t.package_id = $1
			  and d.operation = 'rollback'
			  and t.state in ('installed', 'verified')
		)`, packageID, epID).Scan(&intended)
	return intended, err
}

// queueDriftRepair opens one repair deployment for the package, or adds this
// device to the active one. The new deployment waits for approval.
func (s *Service) queueDriftRepair(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, epID string, p Package) error {
	var depID, state string
	err := tx.QueryRow(ctx, `
		select deployment_id, state from patch_deployments
		where package_id = $1 and operation = 'repair' and state in ('pending_approval','active','paused')
		order by created_at desc limit 1`, p.PackageID).Scan(&depID, &state)
	if err == nil && state == "active" {
		d, err := getDeployment(ctx, tx, depID)
		if err != nil {
			return err
		}
		eps, err := listEndpoints(ctx, tx)
		if err != nil {
			return err
		}
		for _, e := range eps {
			if e.EndpointID == epID {
				return s.ensureTarget(ctx, tx, tenantID, d, e)
			}
		}
		return nil
	}
	if err == nil {
		return nil
	}
	if !noRows(err) {
		return err
	}
	// Churn cap. Every open here is a repair the drift loop started on its
	// own; if the package keeps coming back off the device (a user keeps
	// uninstalling it, a group policy strips it), the loop would open a new
	// deployment after each one completes, forever. Three a day is plenty
	// for a real drift; more means a human should look at why the removal
	// keeps happening. created_at is an RFC3339Nano UTC text stamp, so the
	// string compare is only exact when the fractional parts are the same
	// length -- a boundary error of under a second, which is immaterial to
	// a 24-hour cap of 3.
	var recent int
	threshold := s.now().Add(-driftRepairWindow).UTC().Format(time.RFC3339Nano)
	if err := tx.QueryRow(ctx, `
		select count(*) from patch_deployments
		where package_id = $1 and operation = 'repair' and created_by = $2
		  and created_at > $3`, p.PackageID, "system:drift", threshold).Scan(&recent); err != nil {
		return err
	}
	if recent >= driftRepairCap {
		s.emitAlertOnce(ctx, tenantID, kindDriftRepairSuppressed,
			"Auto-repair paused for "+p.PackageID,
			fmt.Sprintf("%d system-opened repair deployments for this package in the last 24 h; no new one is opened while the cap holds. Check why the package keeps leaving the device; the cap lifts after the period clears.", recent),
			"/patches/automation")
		return nil
	}

	name := p.Title
	if name == "" {
		name = p.PackageID
	}
	if len(name) > 60 {
		name = name[:60]
	}
	n := NewDeployment{
		Name: "Repair " + name, PackageID: p.PackageID, Operation: "repair",
		RingMode: RingModeFleet, Speed: "emergency", AdminOnly: true,
		Justification: "inventory no longer shows this package",
		MaxFailurePct: 10, MaxRetries: 3, RebootPolicy: "never",
	}
	if err := n.validate(); err != nil {
		return err
	}
	_, err = s.createDeploymentTx(ctx, tx, tenantID, "system:drift", n)
	return err
}
