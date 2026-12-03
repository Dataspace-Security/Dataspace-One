package patch

import (
	"context"
	"encoding/json"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TriggerScope selects which staged targets an administrator installs now. The
// filters combine: a target must match every one that is set. All with no
// other filter means every staged or deferred target of the deployment.
type TriggerScope struct {
	All         bool     `json:"all,omitempty"`
	Ring        *int     `json:"ring,omitempty"`
	EndpointIDs []string `json:"endpoint_ids,omitempty"`
	// IgnoreWindow asks the device to install outside the maintenance window.
	// It is honoured only if the deployment itself allows ignoring windows.
	IgnoreWindow bool `json:"ignore_window,omitempty"`
}

// TriggerResult says what a trigger did.
type TriggerResult struct {
	TriggerID    string   `json:"trigger_id"`
	Requested    int      `json:"requested"`
	IgnoreWindow bool     `json:"ignore_window"`
	Endpoints    []string `json:"endpoints"`
}

// TriggerInstall asks every selected, already-staged target to install now. It
// never installs anything that is not staged: only targets in staged or
// deferred state are selected, and the device still re-verifies its signed
// ticket before acting. Each selected device gets an install_staged command on
// the existing command channel.
//
// The trigger marks, the per-target audit entries, the deployment-level audit
// entry and the queued commands all commit in one tenant transaction; devices
// are woken after the commit.
func (s *Service) TriggerInstall(ctx context.Context, tenantID uuid.UUID, actor, deploymentID string, scope TriggerScope, reason string) (TriggerResult, error) {
	if err := requireReason(reason); err != nil {
		return TriggerResult{}, err
	}
	if !scope.All && scope.Ring == nil && len(scope.EndpointIDs) == 0 {
		return TriggerResult{}, errf(ErrInvalid, "scope must set all, a ring or endpoint ids")
	}
	only := map[string]bool{}
	for _, e := range scope.EndpointIDs {
		only[e] = true
	}

	res := TriggerResult{TriggerID: uuid.NewString(), Endpoints: []string{}}
	var woken []uuid.UUID
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		res.Requested, res.Endpoints, woken = 0, []string{}, nil
		if err := refuseIfInstallHalted(ctx, tx); err != nil {
			return err
		}
		// Row lock, like the other deployment actions: a replica cannot pause or
		// cancel the deployment between this check and the commands.
		if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, deploymentID); err != nil {
			return err
		}
		d, err := getDeployment(ctx, tx, deploymentID)
		if err != nil {
			return err
		}
		if d.State != "active" {
			return errf(ErrConflict, "deployment %s is %s; only an active deployment can be triggered", deploymentID, d.State)
		}
		res.IgnoreWindow = scope.IgnoreWindow && d.IgnoreWindows

		rows, err := tx.Query(ctx, `
			select endpoint_id, package_id, ring from patch_targets
			where deployment_id = $1 and state in ('staged','downloaded','deferred')
			order by ring, endpoint_id
			for update`, deploymentID)
		if err != nil {
			return err
		}
		type ref struct {
			ep, pkg string
			ring    int
		}
		var sel []ref
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.ep, &r.pkg, &r.ring); err != nil {
				rows.Close()
				return err
			}
			if scope.Ring != nil && r.ring != *scope.Ring {
				continue
			}
			if len(only) > 0 && !only[r.ep] {
				continue
			}
			sel = append(sel, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		now := s.nowStr()
		held := 0
		for _, r := range sel {
			deviceID, err := uuid.Parse(r.ep)
			if err != nil {
				continue // not a device-backed endpoint: nothing to command
			}
			if !d.Emergency && !res.IgnoreWindow {
				mw, mwErr := s.windowForEndpoint(ctx, tenantID, r.ep)
				if mwErr != nil {
					return mwErr
				}
				if holdOutsideWindow(mw, s.now(), false) {
					held++
					continue
				}
			}
			payload, err := json.Marshal(protocol.InstallStagedPayload{
				DeploymentID: deploymentID, PackageID: r.pkg, TriggerID: res.TriggerID,
				RequestedBy: actor, IgnoreWindow: res.IgnoreWindow,
			})
			if err != nil {
				return err
			}
			cmdID, err := insertCommandTx(ctx, tx, tenantID, deviceID, protocol.CommandKindInstallStaged, payload)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				update patch_targets set trigger = 'admin', trigger_by = $3, updated_at = $4
				where deployment_id = $1 and endpoint_id = $2`, deploymentID, r.ep, actor, now); err != nil {
				return err
			}
			details := map[string]any{"deployment": deploymentID, "device": r.ep, "trigger_id": res.TriggerID,
				"command_id": cmdID.String(), "ignore_window": res.IgnoreWindow, "reason": reason}
			if d.Emergency {
				mw, mwErr := s.windowForEndpoint(ctx, tenantID, r.ep)
				if mwErr != nil {
					return mwErr
				}
				if mw.ID != uuid.Nil && !mw.InWindow(s.now()) {
					details["bypasses_maintenance_window"] = true
				}
			}
			if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "target.install_requested", ObjectType: "target",
				ObjectID: deploymentID + "/" + r.ep, PackageID: r.pkg,
				Details: details}); err != nil {
				return err
			}
			res.Endpoints = append(res.Endpoints, r.ep)
			woken = append(woken, deviceID)
		}
		res.Requested = len(res.Endpoints)
		if res.Requested == 0 && held > 0 {
			return errf(ErrConflict, "outside the maintenance window; an emergency approval can start it anyway")
		}

		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.install_triggered", ObjectType: "deployment",
			ObjectID: deploymentID, PackageID: d.PackageID,
			Details: map[string]any{"scope": scope, "requested": res.Requested, "candidates": len(sel),
				"trigger_id": res.TriggerID, "ignore_window": res.IgnoreWindow, "reason": reason}})
	})
	if err != nil {
		return TriggerResult{}, err
	}
	if s.notify != nil {
		for _, dev := range woken {
			s.notify(tenantID, dev)
		}
	}
	return res, nil
}
