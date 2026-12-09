package patch

import (
	"context"
	"encoding/json"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Pre- and post-install scripts (PRD 10.4).
//
// A deployment may name a script from the workspace's script library to run
// on each device before the installer (stop a service, check a precondition)
// and one to run after it (start the service again, clear a cache). They
// come from the same signed, approved library as any other script run, with
// its tiers:
//
//   - only a single script (not a detect/fix pair) of the read_only or
//     change tier. A high-tier script needs a second person each time it
//     runs (internal/server/scripts), and a deployment that runs on a
//     thousand machines is not the place to skip that;
//   - the version current when the deployment is created is pinned, with
//     its digest, so a later edit to the script does not change what an
//     approved deployment runs;
//   - the body travels inside the signed patch ticket, so the patch
//     signature covers it and the device runs exactly what was approved. Only
//     an agent that accepts new ticket fields gets such a ticket; an older one
//     keeps the assignment pending rather than install without the check.
//
// Whoever creates the deployment must hold script.run and the workspace
// must have scripts switched on; the API checks both (patch_ops.go).
//
// On the device a pre-script that exits non-zero or times out stops that
// device's install: it is reported failed in the pre_script class, which is
// not retried on its own. The post-script's result is recorded; a failing
// post-script does not undo an install that succeeded. Both outcomes (exit
// code, timeout, the tail of the output) are kept on the target.

// pinDeploymentScripts checks the named scripts and records the versions.
func pinDeploymentScripts(ctx context.Context, tx pgx.Tx, depID string, n *NewDeployment) error {
	if n.PreScriptID == nil && n.PostScriptID == nil {
		return nil
	}
	if n.ScriptTimeoutSeconds < 0 || n.ScriptTimeoutSeconds > 3600 {
		return errf(ErrInvalid, "script_timeout_seconds must be 0-3600")
	}
	pin := func(id *uuid.UUID) (int, error) {
		if id == nil {
			return 0, nil
		}
		var kind, tier string
		var version int
		var archived bool
		err := tx.QueryRow(ctx, `
			select s.kind, s.current_version, s.archived_at is not null, v.tier
			from scripts s join script_versions v on v.tenant_id = s.tenant_id and v.script_id = s.id and v.version = s.current_version
			where s.id = $1`, *id).Scan(&kind, &version, &archived, &tier)
		if noRows(err) {
			return 0, errf(ErrInvalid, "script %s is not in the library", id)
		}
		if err != nil {
			return 0, err
		}
		switch {
		case archived:
			return 0, errf(ErrInvalid, "script %s is archived", id)
		case kind != "single":
			return 0, errf(ErrInvalid, "a pre/post-install script must be a single script, not a detect/fix pair")
		case tier == protocol.ScriptTierHigh:
			return 0, errf(ErrInvalid, "a high-tier script needs a second person for each run; it cannot run as a pre/post-install script")
		}
		return version, nil
	}
	var err error
	if n.PreScriptVersion, err = pin(n.PreScriptID); err != nil {
		return err
	}
	if n.PostScriptVersion, err = pin(n.PostScriptID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `update patch_deployments set pre_script_id = $2, pre_script_version = $3,
		post_script_id = $4, post_script_version = $5, script_timeout_seconds = $6 where deployment_id = $1`,
		depID, n.PreScriptID, n.PreScriptVersion, n.PostScriptID, n.PostScriptVersion, n.ScriptTimeoutSeconds)
	return err
}

// loadPatchScript reads one pinned script version for the ticket.
func loadPatchScript(ctx context.Context, tx pgx.Tx, id *uuid.UUID, version, timeout int) (*protocol.PatchScript, error) {
	if id == nil || version <= 0 {
		return nil, nil
	}
	ps := protocol.PatchScript{ScriptID: id.String(), Version: version}
	err := tx.QueryRow(ctx, `
		select s.name, v.shell, v.tier, v.body, v.timeout_seconds, v.digest
		from scripts s join script_versions v on v.tenant_id = s.tenant_id and v.script_id = s.id
		where s.id = $1 and v.version = $2`, *id, version).Scan(&ps.Name, &ps.Shell, &ps.Tier, &ps.Body, &ps.TimeoutSeconds, &ps.Digest)
	if noRows(err) {
		// The script was deleted after the deployment was approved: sign
		// nothing, the target stays pending, and the deployment page says
		// why when an operator looks.
		return nil, errf(ErrForbidden, "the deployment's script %s version %d is gone", id, version)
	}
	if err != nil {
		return nil, err
	}
	if timeout > 0 {
		ps.TimeoutSeconds = timeout
	}
	return &ps, nil
}

// fillTicketScripts loads the deployment's pinned scripts into d.
func fillTicketScripts(ctx context.Context, tx pgx.Tx, d *Deployment) error {
	var err error
	if d.preScript, err = loadPatchScript(ctx, tx, d.PreScriptID, d.PreScriptVersion, d.ScriptTimeoutSeconds); err != nil {
		return err
	}
	d.postScript, err = loadPatchScript(ctx, tx, d.PostScriptID, d.PostScriptVersion, d.ScriptTimeoutSeconds)
	return err
}

// maxScriptOutcomes bounds what one report may store.
const maxScriptOutcomes = 4

// recordScriptOutcomes stores the pre/post results a device reported.
func recordScriptOutcomes(ctx context.Context, tx pgx.Tx, depID, epID string, in []protocol.PatchScriptOutcome) error {
	out := make([]protocol.PatchScriptOutcome, 0, len(in))
	for _, o := range in {
		if len(out) == maxScriptOutcomes {
			break
		}
		if o.Phase != protocol.PatchScriptPre && o.Phase != protocol.PatchScriptPost {
			continue
		}
		o.ScriptID = truncate(o.ScriptID, 64)
		o.Output = truncate(o.Output, 4000)
		o.Error = truncate(o.Error, 500)
		out = append(out, o)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `update patch_targets set script_results = $3 where deployment_id = $1 and endpoint_id = $2`,
		depID, epID, raw)
	return err
}
