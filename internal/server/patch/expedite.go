package patch

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// "Expedite this KEV patch now."
//
// A patch that fixes a vulnerability CISA lists as exploited in the wild should
// not wait a day in every ring. Expediting it approves the package (as the
// person expediting, when it still needs approval), and sends it through every
// fleet ring at emergency speed: no soak, no promotion window, no user
// deferral (the deadline is now), maintenance windows ignored. The failure
// threshold still auto-pauses it, because a patch that breaks machines is
// worse than a late one.
//
// The deployment starts at once, approved by whoever expedited it: the
// expedite IS the approval. A tenant that wants two people for it puts
// "patch.expedite" behind change approval (Settings > Change approvals); the
// API then files a request, and the second person's approval runs this with
// both names on the deployment. Either way it is audited as
// deployment.expedited.
//
// Only a patch that fixes a KEV-listed CVE can be expedited: everything else
// goes through the rings at its normal pace.

// ExpediteResult is what Expedite did.
type ExpediteResult struct {
	PackageID  string     `json:"package_id"`
	KEV        []KEVEntry `json:"kev"`
	Deployment Deployment `json:"deployment"`
	// Converted is true when an existing deployment of the patch was sped up
	// rather than a new one created.
	Converted bool `json:"converted"`
}

// expediteRequirements checks that the package fixes a KEV CVE and returns
// the entries.
func (s *Service) expediteKEV(ctx context.Context, tx pgx.Tx, p Package) ([]KEVEntry, error) {
	cves, err := packageCVEs(ctx, tx, []Package{p})
	if err != nil {
		return nil, err
	}
	kev, err := kevFor(ctx, tx, cves[p.PackageID])
	if err != nil {
		return nil, err
	}
	var out []KEVEntry
	for _, c := range cves[p.PackageID] {
		if e, ok := kev[c]; ok {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, errf(ErrConflict, "package %s fixes no CVE on the imported KEV list; only a known-exploited fix can be expedited", p.PackageID)
	}
	return out, nil
}

// CheckExpedite reports whether a package may be expedited now, without
// changing anything (the API calls it before filing a change request).
func (s *Service) CheckExpedite(ctx context.Context, tenantID uuid.UUID, packageID string) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := getPackage(ctx, tx, packageID)
		if err != nil {
			return err
		}
		if p.State != "quarantined" && p.State != "approved" {
			return errf(ErrConflict, "package %s is %s", packageID, p.State)
		}
		_, err = s.expediteKEV(ctx, tx, p)
		return err
	})
}

// Expedite sends a KEV patch to the whole fleet now. approvers are the people
// standing behind it: the person who asked, and the second person when it
// went through change approval. The first is the actor of the package
// approval.
func (s *Service) Expedite(ctx context.Context, tenantID uuid.UUID, approvers []string, packageID, reason string) (ExpediteResult, error) {
	if err := requireReason(reason); err != nil {
		return ExpediteResult{}, err
	}
	if len(approvers) == 0 || strings.TrimSpace(approvers[0]) == "" {
		return ExpediteResult{}, errf(ErrInvalid, "an approver is required")
	}
	actor := approvers[0]
	if err := s.CheckExpedite(ctx, tenantID, packageID); err != nil {
		return ExpediteResult{}, err
	}
	// Approve the package first when it still waits (publishes its content).
	p, err := s.GetPackage(ctx, tenantID, packageID)
	if err != nil {
		return ExpediteResult{}, err
	}
	if p.State == "quarantined" {
		for _, by := range approvers {
			if approvedBy(p, by) {
				continue
			}
			if p, err = s.SetPackageState(ctx, tenantID, by, packageID, "approve", "expedited: "+reason, s.PublishFunc(tenantID)); err != nil {
				return ExpediteResult{}, err
			}
			if p.State == "approved" {
				break
			}
		}
		if p.State != "approved" {
			return ExpediteResult{}, errf(ErrConflict, "package %s needs %d approvals at %s severity; it has %d",
				packageID, p.ApprovalsRequired, p.Severity, len(p.Approvals))
		}
	}

	var out ExpediteResult
	out.PackageID = packageID
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, packageID)
		if err != nil {
			return err
		}
		if out.KEV, err = s.expediteKEV(ctx, tx, p); err != nil {
			return err
		}
		now := s.now().UTC()
		just := "expedited known-exploited fix: " + reason
		appr := make([]Approval, 0, len(approvers))
		for _, by := range approvers {
			appr = append(appr, Approval{By: by, Reason: just})
		}

		var existing string
		e := tx.QueryRow(ctx, `select deployment_id from patch_deployments
			where package_id = $1 and operation = 'install' and state in ('pending_approval','active','paused')
			order by created_at desc limit 1 for update`, packageID).Scan(&existing)
		switch {
		case e == nil:
			// Speed up the deployment already under way: every ring at
			// once, deadline now, windows ignored. The policy revision rises
			// so devices holding a ticket get the new one at their next sync.
			d, err := getDeployment(ctx, tx, existing)
			if err != nil {
				return err
			}
			// approvals_required is NOT lowered here. An expedite speeds the
			// delivery up; it is not a standing waiver of the tenant's
			// two-person rule. The expedite's approvers are recorded as its
			// approvals, and a requirement of two or more still starts only
			// when the tally says so -- so an expedite by the creator alone
			// cannot be the whole approval.
			if _, err := tx.Exec(ctx, `
				update patch_deployments set speed = 'emergency', soak_minutes = 0, min_success_pct = 0,
					auto_advance = true, auto_ring_limit = 9, emergency = true, ignore_windows = true,
					admin_only = false, deadline = $2, justification = $3, policy_rev = policy_rev + 1,
					source = 'expedite', updated_at = $4,
					state = case when state = 'paused' then 'active' else state end
				where deployment_id = $1`, existing, now.Format(time.RFC3339), truncate(just, 500), s.nowStr()); err != nil {
				return err
			}
			if d.State == "pending_approval" {
				d, err = getDeployment(ctx, tx, existing)
				if err != nil {
					return err
				}
				if _, err := s.approveAs(ctx, tx, tenantID, d, appr); err != nil {
					return err
				}
			}
			out.Converted = true
			out.Deployment.DeploymentID = existing
		case noRows(e):
			n := NewDeployment{
				PackageID: packageID, Name: truncate("Expedited: "+p.Title, 200), RingMode: RingModeFleet,
				Speed: rollout.SpeedEmergency, MaxFailurePct: 10, MaxRetries: 2, Emergency: true, Justification: just,
				IgnoreWindows: true, Deadline: now.Format(time.RFC3339), RebootPolicy: "at_deadline",
			}
			if err := n.validate(); err != nil {
				return err
			}
			d, err := s.createDeploymentTx(ctx, tx, tenantID, actor, n)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update patch_deployments set source = 'expedite' where deployment_id = $1`, d.DeploymentID); err != nil {
				return err
			}
			// The expedite's approvers are recorded as its approvals, and the
			// deployment keeps the tenant's approvals_required (d.ApprovalsRequired,
			// not overridden here). That is what keeps a two-person requirement a
			// two-person one: the tally (in approveAs) excludes the creator, so an
			// expedite that names only the creator cannot be the whole approval. A
			// tenant that wants the second person files it behind change approval
			// (Settings > Change approvals); the executor then runs this with both
			// people on it.
			if _, err := s.approveAs(ctx, tx, tenantID, d, appr); err != nil {
				return err
			}
			out.Deployment.DeploymentID = d.DeploymentID
		default:
			return e
		}
		cves := make([]string, 0, len(out.KEV))
		for _, k := range out.KEV {
			cves = append(cves, k.CVE)
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.expedited", ObjectType: "deployment",
			ObjectID: out.Deployment.DeploymentID, PackageID: packageID,
			Details: map[string]any{"reason": reason, "kev": cves, "approvers": approvers, "converted": out.Converted,
				"alert": "kev_patch_expedited"}}); err != nil {
			return err
		}
		if err := s.evaluate(ctx, tx, tenantID, out.Deployment.DeploymentID, -1); err != nil {
			return err
		}
		out.Deployment, err = s.getDeploymentCounted(ctx, tx, out.Deployment.DeploymentID)
		return err
	})
	if err != nil {
		return ExpediteResult{}, fmt.Errorf("expedite %s: %w", packageID, err)
	}
	return out, nil
}
