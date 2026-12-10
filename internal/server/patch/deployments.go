package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Bounds for NewDeployment.DeferStepMinutes (mirrors the 0079 CHECK).
const (
	DefaultDeferStepMinutes = 240
	MinDeferStepMinutes     = 5
	MaxDeferStepMinutes     = 10080
)

// nullIfEmpty stores a blank prerequisite as NULL. The column is a foreign
// key, and an empty string matches no deployment.
func nullIfEmpty(s string) any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return s
}

// unverifiedDetail prefixes the detail of an install the agent reported done
// that inventory never confirmed. Such a target counts as a failure for the
// auto-pause threshold -- the verification/tamper check. The time-based sweep
// that sets it is in sweep.go; the constant is shared so the evaluate query and
// the sweep agree on what "unverified" looks like.
const unverifiedDetail = "installed but not confirmed by inventory"

var unverifiedLike = unverifiedDetail + "%"

// depCols lists the patch_deployments columns in scan order.
const depCols = `id, deployment_id, package_id, name, state, emergency, justification, rings, current_ring,
	max_failure_pct, max_retries, window_start, window_end, created_by, created_at, updated_at, state_reason,
	deadline, max_concurrent, reboot_policy, ignore_windows, health_checks, operation, auto_advance,
	approvals_required, rejected_by, rejected_at, activated_at, keep_apps_open,
	admin_only, bandwidth_kbps, defer_step_minutes, policy_rev,
	ring_mode, speed, soak_minutes, min_success_pct, auto_ring_limit, ring_entered_at, source, rule_id,
	prerequisite_deployment_id, pre_script_id, pre_script_version, post_script_id, post_script_version,
	script_timeout_seconds, pre_download`

func scanDeployment(sc interface{ Scan(...any) error }) (Deployment, error) {
	var d Deployment
	var rings, hc string
	var limit int
	var prereq *string
	err := sc.Scan(&d.ID, &d.DeploymentID, &d.PackageID, &d.Name, &d.State, &d.Emergency, &d.Justification, &rings,
		&d.CurrentRing, &d.MaxFailurePct, &d.MaxRetries, &d.WindowStart, &d.WindowEnd, &d.CreatedBy, &d.CreatedAt,
		&d.UpdatedAt, &d.StateReason, &d.Deadline, &d.MaxConcurrent, &d.RebootPolicy, &d.IgnoreWindows, &hc,
		&d.Operation, &d.AutoAdvance, &d.ApprovalsRequired, &d.RejectedBy, &d.RejectedAt, &d.ActivatedAt, &d.KeepAppsOpen,
		&d.AdminOnly, &d.BandwidthKbps, &d.DeferStepMinutes, &d.PolicyRev,
		&d.RingMode, &d.Speed, &d.SoakMinutes, &d.MinSuccessPct, &limit, &d.RingEnteredAt, &d.Source, &d.RuleID,
		&prereq, &d.PreScriptID, &d.PreScriptVersion, &d.PostScriptID, &d.PostScriptVersion, &d.ScriptTimeoutSeconds,
		&d.PreDownload)
	if err != nil {
		return d, err
	}
	if limit < noRingLimit {
		d.AutoRingLimit = &limit
	}
	json.Unmarshal([]byte(rings), &d.Rings)
	json.Unmarshal([]byte(hc), &d.HealthChecks)
	if d.HealthChecks == nil {
		d.HealthChecks = []HealthCheck{}
	}
	d.Counts = map[string]int{}
	d.Approvals = []Approval{}
	if prereq != nil {
		d.PrerequisiteDeploymentID = *prereq
	}
	return d, nil
}

func getDeployment(ctx context.Context, tx pgx.Tx, id string) (Deployment, error) {
	d, err := scanDeployment(tx.QueryRow(ctx, `select `+depCols+` from patch_deployments where deployment_id = $1`, id))
	if noRows(err) {
		return d, errf(ErrNotFound, "deployment %s", id)
	}
	return d, err
}

func (s *Service) getDeploymentCounted(ctx context.Context, tx pgx.Tx, id string) (Deployment, error) {
	d, err := getDeployment(ctx, tx, id)
	if err != nil {
		return d, err
	}
	return d, s.fillCounts(ctx, tx, &d)
}

func (s *Service) fillCounts(ctx context.Context, tx pgx.Tx, d *Deployment) error {
	if err := s.fillApprovals(ctx, tx, d); err != nil {
		return err
	}
	if err := fillScope(ctx, tx, d); err != nil {
		return err
	}
	if err := fillPrestageCounts(ctx, tx, d); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `select state, count(*) from patch_targets where deployment_id = $1 group by state`, d.DeploymentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return err
		}
		d.Counts[st] = n
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	return s.fillPromotion(ctx, tx, d)
}

// fillDeploymentMethods copies each deployment's catalogue methods from its
// package. A deployment whose package is gone keeps Methods empty.
func (s *Service) fillDeploymentMethods(ctx context.Context, tx pgx.Tx, ds []Deployment) error {
	if len(ds) == 0 {
		return nil
	}
	ids := make([]string, 0, len(ds))
	seen := map[string]bool{}
	for _, d := range ds {
		if d.PackageID != "" && !seen[d.PackageID] {
			seen[d.PackageID] = true
			ids = append(ids, d.PackageID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `select `+packageCols+` from patch_packages where package_id = any($1)`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	byID := map[string]Package{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return err
		}
		byID[p.PackageID] = p
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range ds {
		p, ok := byID[ds[i].PackageID]
		if !ok {
			continue
		}
		if m, ok := catalogueMethods(p); ok {
			ds[i].Methods = &m
		}
		ds[i].RebootWarning = rebootWarning(p.Reboot, ds[i].RebootPolicy, ds[i].Operation)
	}
	return nil
}

// rebootWarning is what the plan should say about restarts: an install that
// only completes after a restart, under a policy that never restarts, leaves
// every device pending a restart (and not compliant) until someone restarts
// it by hand. Drift repair and block-list rollbacks use "never" on purpose,
// so this warns rather than refuses.
func rebootWarning(reboot, policy, operation string) string {
	if operation == "rollback" {
		return ""
	}
	switch {
	case reboot == manifest.RebootAlways && policy == "never":
		return "This package always needs a restart to finish, and the reboot policy never restarts: devices stay pending a restart, and do not count as compliant, until someone restarts them."
	case reboot == manifest.RebootMay && policy == "never":
		return "This package may need a restart to finish, and the reboot policy never restarts: some devices may stay pending a restart until someone restarts them."
	}
	return ""
}

// ListDeployments returns deployments newest first.
func (s *Service) ListDeployments(ctx context.Context, tenantID uuid.UUID) ([]Deployment, error) {
	out := []Deployment{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+depCols+` from patch_deployments order by created_at desc`)
		if err != nil {
			return err
		}
		ds := []Deployment{}
		for rows.Next() {
			d, err := scanDeployment(rows)
			if err != nil {
				rows.Close()
				return err
			}
			ds = append(ds, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range ds {
			if err := s.fillCounts(ctx, tx, &ds[i]); err != nil {
				return err
			}
		}
		if err := s.fillDeploymentMethods(ctx, tx, ds); err != nil {
			return err
		}
		out = ds
		return nil
	})
	return out, err
}

// GetDeployment returns one deployment with counts, approvals and targets.
func (s *Service) GetDeployment(ctx context.Context, tenantID uuid.UUID, id string) (Deployment, []Target, error) {
	var d Deployment
	var ts []Target
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		d, err = s.getDeploymentCounted(ctx, tx, id)
		if err != nil {
			return err
		}
		one := []Deployment{d}
		if err := s.fillDeploymentMethods(ctx, tx, one); err != nil {
			return err
		}
		d = one[0]
		ts, err = queryTargets(ctx, tx, s.now(), `t.deployment_id = $1`, id)
		return err
	})
	return d, ts, err
}

// targetOverdue: the deadline has passed and the target has not installed.
func targetOverdue(state, deadline string, now time.Time) bool {
	if deadline == "" {
		return false
	}
	dl, err := time.Parse(time.RFC3339, deadline)
	if err != nil || now.Before(dl) {
		return false
	}
	switch canonicalState(state) {
	case StateInstalled, StateVerified, StateNotApplicable, StateException, StateLostAfterInstall:
		return false
	}
	return true
}

func queryTargets(ctx context.Context, tx pgx.Tx, now time.Time, where string, args ...any) ([]Target, error) {
	rows, err := tx.Query(ctx, `
		select t.deployment_id, d.state, t.package_id, t.endpoint_id, e.hostname, t.ring, t.state, t.attempts,
		       t.detail, t.exit_code, t.updated_at, t.health, t.health_detail, d.operation, t.evidence,
		       t.assigned_at, t.staged_at, t.deferred_until, t.defer_count, t.trigger, t.trigger_by,
		       t.bytes_done, t.bytes_total, d.deadline
		from patch_targets t
		  join patch_endpoints e on e.endpoint_id = t.endpoint_id
		  join patch_deployments d on d.deployment_id = t.deployment_id
		where `+where+` order by t.ring, e.hostname`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Target{}
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.DeploymentID, &t.DeploymentState, &t.PackageID, &t.EndpointID, &t.Hostname, &t.Ring,
			&t.State, &t.Attempts, &t.Detail, &t.ExitCode, &t.UpdatedAt, &t.Health, &t.HealthDetail, &t.Operation, &t.Evidence,
			&t.AssignedAt, &t.StagedAt, &t.DeferredUntil, &t.DeferCount, &t.Trigger, &t.TriggerBy,
			&t.BytesDone, &t.BytesTotal, &t.Deadline); err != nil {
			return nil, err
		}
		t.Overdue = targetOverdue(t.State, t.Deadline, now)
		out = append(out, t)
	}
	return out, rows.Err()
}

// --- prerequisite deployments -------------------------------------------------

// SetPrerequisite links deploymentID to a prerequisite deployment that must
// reach a terminal state before deploymentID may activate.
func (s *Service) SetPrerequisite(ctx context.Context, tenantID uuid.UUID, deploymentID, prereqID string) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := getDeployment(ctx, tx, deploymentID); err != nil {
			return err
		}
		if _, err := getDeployment(ctx, tx, prereqID); err != nil {
			return err
		}
		if deploymentID == prereqID {
			return errf(ErrInvalid, "a deployment cannot be its own prerequisite")
		}
		now := s.nowStr()
		if _, err := tx.Exec(ctx, `
			update patch_deployments set prerequisite_deployment_id = $2, updated_at = $3
			where deployment_id = $1`,
			deploymentID, prereqID, now); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.prerequisite_set", ObjectType: "deployment", ObjectID: deploymentID,
			Details: map[string]any{"prerequisite": prereqID}})
	})
}

// terminalStates are the deployment states a prerequisite must be in.
var terminalStates = map[string]bool{
	"completed":   true,
	"rolled_back": true,
	"halted":      true,
	"superseded":  true,
	"cancelled":   true,
	"rejected":    true,
}

// checkPrerequisite returns an error if the deployment's prerequisite is not
// yet in a terminal state. If the prerequisite is missing the deployment stays
// in pending_approval with reason.
func (s *Service) checkPrerequisite(ctx context.Context, tx pgx.Tx, d Deployment) error {
	if d.PrerequisiteDeploymentID == "" {
		return nil
	}
	pr, err := getDeployment(ctx, tx, d.PrerequisiteDeploymentID)
	if err != nil {
		return errf(ErrConflict, "prerequisite deployment %s not found", d.PrerequisiteDeploymentID)
	}
	if !terminalStates[pr.State] {
		return errf(ErrConflict, "prerequisite deployment %s is %s; it must reach a terminal state (completed, rolled_back, halted, superseded, cancelled or rejected) first", d.PrerequisiteDeploymentID, pr.State)
	}
	return nil
}

// --- validation -----------------------------------------------------------

var (
	hhmm = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

func cleanGroups(gs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, g := range gs {
		g = strings.TrimSpace(g)
		if g != "" && !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out
}

func (n *NewDeployment) validate() error {
	var errs []string
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" {
		errs = append(errs, "name required")
	}
	errs = append(errs, n.applyPromotion()...)
	if len(n.Rings) == 0 || len(n.Rings) > 10 {
		errs = append(errs, "1-10 rings required")
	}
	for i := range n.Rings {
		n.Rings[i].Name = strings.TrimSpace(n.Rings[i].Name)
		n.Rings[i].Groups = cleanGroups(n.Rings[i].Groups)
		if n.Rings[i].Name == "" || len(n.Rings[i].Groups) == 0 {
			errs = append(errs, fmt.Sprintf("ring %d needs a name and at least one group", i+1))
		}
	}
	if n.MaxFailurePct < 0 || n.MaxFailurePct > 100 {
		errs = append(errs, "max_failure_pct must be 0-100")
	}
	if n.MaxRetries < 0 || n.MaxRetries > 10 {
		errs = append(errs, "max_retries must be 0-10")
	}
	if (n.WindowStart == "") != (n.WindowEnd == "") {
		errs = append(errs, "window_start and window_end must both be set or both empty")
	} else if n.WindowStart != "" && (!hhmm.MatchString(n.WindowStart) || !hhmm.MatchString(n.WindowEnd)) {
		errs = append(errs, "window times must be HH:MM (UTC)")
	}
	if n.Emergency && strings.TrimSpace(n.Justification) == "" {
		errs = append(errs, "emergency deployments require a justification")
	}
	if n.Deadline != "" {
		dl, err := time.Parse(time.RFC3339, n.Deadline)
		if err != nil {
			errs = append(errs, "deadline must be RFC 3339")
		} else {
			n.Deadline = dl.UTC().Format(time.RFC3339)
		}
	}
	if n.MaxConcurrent < 0 {
		errs = append(errs, "max_concurrent must be >= 0")
	}
	switch n.RebootPolicy {
	case "":
		n.RebootPolicy = "never"
	case "never", "in_window", "at_deadline":
	default:
		errs = append(errs, "reboot_policy must be never, in_window or at_deadline")
	}
	if n.RebootPolicy == "at_deadline" && n.Deadline == "" {
		errs = append(errs, "reboot_policy at_deadline needs a deadline")
	}
	switch n.Operation {
	case "":
		n.Operation = "install"
	case "install":
	case "rollback":
		if strings.TrimSpace(n.Justification) == "" {
			errs = append(errs, "rollback deployments require a justification")
		}
	case "repair":
	default:
		errs = append(errs, "operation must be install, repair or rollback")
	}
	if n.BandwidthKbps < 0 {
		errs = append(errs, "bandwidth_kbps must be >= 0")
	}
	if n.DeferStepMinutes == 0 {
		n.DeferStepMinutes = DefaultDeferStepMinutes
	} else if n.DeferStepMinutes < MinDeferStepMinutes || n.DeferStepMinutes > MaxDeferStepMinutes {
		errs = append(errs, fmt.Sprintf("defer_step_minutes must be %d-%d", MinDeferStepMinutes, MaxDeferStepMinutes))
	}
	if n.Operation == "rollback" {
		// A rollback removes bad content: an end user never gets to postpone it.
		n.AdminOnly = true
	}
	if (n.Operation == "install" || n.Operation == "repair") && !n.AdminOnly && n.Deadline == "" {
		// Without a deadline a user could defer forever.
		errs = append(errs, "an install that end users may defer needs a deadline (or set admin_only)")
	}
	if n.HealthChecks == nil {
		n.HealthChecks = []HealthCheck{}
	}
	if len(n.HealthChecks) > 20 {
		errs = append(errs, "at most 20 health checks")
	}
	for i, h := range n.HealthChecks {
		// One validator for the server and the agent (protocol/healthcheck.go):
		// services, ports, processes, a local HTTP probe and a database probe.
		if err := protocol.ValidateHealthCheck(protocol.HealthCheck{Type: h.Type, Name: h.Name}); err != nil {
			errs = append(errs, fmt.Sprintf("health_checks[%d]: %v", i, err))
		}
	}
	if len(errs) > 0 {
		return errf(ErrInvalid, "%s", strings.Join(errs, "; "))
	}
	return nil
}

// InWindow reports whether now (UTC) falls in [start,end); wraps midnight.
func InWindow(start, end string, now time.Time) bool {
	if start == "" {
		return true
	}
	cur := now.UTC().Format("15:04")
	if start <= end {
		return cur >= start && cur < end
	}
	return cur >= start || cur < end
}

// --- create ---------------------------------------------------------------

func awaitingReason(have, need int) string {
	return fmt.Sprintf("waiting for approval (%d of %d people)", have+1, need+1)
}

// CreateDeployment validates and records a deployment in pending_approval with
// no targets (nothing dispatches until the two-person rule is satisfied).
func (s *Service) CreateDeployment(ctx context.Context, tenantID uuid.UUID, actor string, n NewDeployment) (Deployment, error) {
	if err := n.validate(); err != nil {
		return Deployment{}, err
	}
	var out Deployment
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = s.createDeploymentTx(ctx, tx, tenantID, actor, n)
		if err != nil {
			return err
		}
		// The devices the requested scope covers may download the payload
		// while the deployment waits for approval (prestage.go).
		return s.seedPrestage(ctx, tx, tenantID, out)
	})
	return out, err
}

// createDeploymentTx is CreateDeployment inside the caller's transaction, for
// the paths that create and start a deployment in one go (an auto-approve
// rule, an expedited KEV patch). n must already be validated.
func (s *Service) createDeploymentTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, actor string, n NewDeployment) (Deployment, error) {
	var out Deployment
	err := func() error {
		if err := refuseIfInstallHalted(ctx, tx); err != nil {
			return err
		}
		p, err := s.loadPackage(ctx, tx, n.PackageID)
		if err != nil {
			return err
		}
		rollback := n.Operation == "rollback"
		switch {
		case rollback && p.State != "approved" && p.State != "revoked":
			return errf(ErrConflict, "package %s is %s; only approved or revoked packages can be rolled back", p.PackageID, p.State)
		case !rollback && p.State != "approved":
			return errf(ErrConflict, "package %s is %s; only approved packages can be deployed", p.PackageID, p.State)
		}
		if rollback {
			if why := RollbackUnsupported(p); why != "" {
				return errf(ErrConflict, "rollback not supported for %s: %s", p.PackageID, why)
			}
		}
		// An install and a rollback of the same package would undo each other.
		var other string
		e := tx.QueryRow(ctx, `
			select deployment_id from patch_deployments
			where package_id = $1 and state in ('pending_approval','active','paused') and operation != $2 limit 1`,
			n.PackageID, n.Operation).Scan(&other)
		if e == nil {
			return errf(ErrConflict, "deployment %s of this package is still waiting, active or paused; cancel it first", other)
		} else if !noRows(e) {
			return e
		}
		if err := s.overlappingDeployment(ctx, tx, n); err != nil {
			return err
		}
		pol, err := s.effectivePolicyTx(ctx, tx)
		if err != nil {
			return err
		}
		if pol.SeparationOfDuties {
			for _, a := range p.Approvals {
				if a.By == actor {
					return errf(ErrConflict, "separation of duties: %s approved this package, so a different operator must deploy it", actor)
				}
			}
		}

		id := newBusinessID("d-")
		now := s.nowStr()
		need := pol.RequiredDeploymentApprovals()
		preDownload, err := preDownloadFor(ctx, tx, n.PreDownload)
		if err != nil {
			return err
		}
		action := "deployment.created"
		if n.Emergency {
			action = "deployment.created_emergency"
		}
		if rollback {
			action = "deployment.created_rollback"
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_deployments (id, tenant_id, deployment_id, package_id, name, state, emergency,
				justification, rings, current_ring, max_failure_pct, max_retries, window_start, window_end,
				created_by, created_at, updated_at, state_reason, deadline, max_concurrent, reboot_policy,
				ignore_windows, health_checks, operation, auto_advance, approvals_required, rejected_by,
				rejected_at, activated_at, scope_at, keep_apps_open, admin_only, bandwidth_kbps,
				defer_step_minutes, policy_rev, ring_mode, speed, soak_minutes, min_success_pct, auto_ring_limit,
				prerequisite_deployment_id, pre_download)
			values ($1,$2,$3,$4,$5,'pending_approval',$6,$7,$8,0,$9,$10,$11,$12,$13,$14,$14,$15,$16,$17,$18,
				$19,$20,$21,$22,$23,'','','','',$24,$25,$26,$27,1,$28,$29,$30,$31,$32,$33,$34)`,
			store.NewID(), tenantID, id, n.PackageID, n.Name, n.Emergency, n.Justification, mustJSON(n.Rings),
			n.MaxFailurePct, n.MaxRetries, n.WindowStart, n.WindowEnd, actor, now, awaitingReason(0, need),
			n.Deadline, n.MaxConcurrent, n.RebootPolicy, n.IgnoreWindows, mustJSON(n.HealthChecks), n.Operation,
			n.AutoAdvance, need, n.KeepAppsOpen, n.AdminOnly, n.BandwidthKbps, n.DeferStepMinutes,
			n.RingMode, n.Speed, n.SoakMinutes, n.MinSuccessPct, n.ringLimit(), nullIfEmpty(n.PrerequisiteDeploymentID),
			preDownload); err != nil {
			return err
		}
		// Pin the pre/post-install scripts (prepost.go).
		if err := pinDeploymentScripts(ctx, tx, id, &n); err != nil {
			return err
		}
		details := map[string]any{"name": n.Name, "rings": n.Rings, "max_failure_pct": n.MaxFailurePct, "max_retries": n.MaxRetries,
			"window": n.WindowStart + "-" + n.WindowEnd, "emergency": n.Emergency, "operation": n.Operation,
			"auto_advance": n.AutoAdvance, "approvals_required": need, "alert": "deployment_awaiting_approval",
			"ring_mode": n.RingMode, "speed": n.Speed, "soak_minutes": n.SoakMinutes, "min_success_pct": n.MinSuccessPct,
			"pre_download": preDownload}
		if n.PreScriptID != nil {
			details["pre_script"] = map[string]any{"id": n.PreScriptID.String(), "version": n.PreScriptVersion}
		}
		if n.PostScriptID != nil {
			details["post_script"] = map[string]any{"id": n.PostScriptID.String(), "version": n.PostScriptVersion}
		}
		if n.RingMode == RingModeServers {
			details["manual_steps"] = serverManualSteps
			details["max_concurrent"] = n.MaxConcurrent
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: action, ObjectType: "deployment", ObjectID: id, PackageID: n.PackageID,
			Details: details}); err != nil {
			return err
		}
		out, err = s.getDeploymentCounted(ctx, tx, id)
		return err
	}()
	if err == nil && out.State == "pending_approval" {
		s.emitAlert(ctx, tenantID, "patch.waiting_approval", "Patch deployment awaiting approval",
			fmt.Sprintf("%s (%s) requires %d approval(s) before starting.", out.Name, out.PackageID, out.ApprovalsRequired),
			"/patches/approvals")
	}
	return out, err
}

// DeploymentAction applies pause/resume/cancel/advance.
//
// advance takes a row lock (select ... for update) like the host's
// AdvanceRollout, so two replicas cannot both advance the same deployment.
func (s *Service) DeploymentAction(ctx context.Context, tenantID uuid.UUID, actor, id, action, reason string) (Deployment, error) {
	if action != "advance" {
		if err := requireReason(reason); err != nil {
			return Deployment{}, err
		}
	}
	var out Deployment
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Lock the row: advance/pause/resume/cancel must not race a replica.
		if _, err := tx.Exec(ctx, `select 1 from patch_deployments where deployment_id = $1 for update`, id); err != nil {
			return err
		}
		d, err := s.getDeploymentCounted(ctx, tx, id)
		if err != nil {
			return err
		}
		to := d.State
		ring := d.CurrentRing
		switch action {
		case "pause":
			if d.State != "active" {
				return errf(ErrConflict, "can only pause an active deployment (is %s)", d.State)
			}
			to = "paused"
		case "resume":
			if d.State != "paused" {
				return errf(ErrConflict, "can only resume a paused deployment (is %s)", d.State)
			}
			to = "active"
		case "cancel":
			if d.State != "active" && d.State != "paused" && d.State != "pending_approval" {
				return errf(ErrConflict, "cannot cancel a %s deployment", d.State)
			}
			to = "cancelled"
		case "advance":
			if d.State != "active" {
				return errf(ErrConflict, "can only advance an active deployment (is %s)", d.State)
			}
			if d.CurrentRing >= len(d.Rings)-1 {
				return errf(ErrConflict, "already on the last ring")
			}
			var busy int
			if err := tx.QueryRow(ctx, `
				select count(*) from patch_targets
				where deployment_id = $1 and ring = $2
				  and state in ('assigned','downloading','downloaded','staged','deferred','installing')`,
				id, d.CurrentRing).Scan(&busy); err != nil {
				return err
			}
			if busy > 0 {
				return errf(ErrConflict, "%d endpoint(s) in the current ring are still downloading, staged or installing", busy)
			}
			ring++
		default:
			return errf(ErrInvalid, "unknown action %s", action)
		}
		if _, err := tx.Exec(ctx, `
			update patch_deployments set state = $2, current_ring = $3, state_reason = $4, updated_at = $5,
				ring_entered_at = case when $3 <> current_ring then $5 else ring_entered_at end
			where deployment_id = $1`, id, to, ring, reason, s.nowStr()); err != nil {
			return err
		}
		if action == "advance" {
			if err := s.restorePulled(ctx, tx, id, ring); err != nil {
				return err
			}
		}
		evAction := "deployment." + map[string]string{"pause": "paused", "resume": "resumed", "cancel": "cancelled", "advance": "advanced"}[action]
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: evAction, ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID,
			Details: map[string]any{"from": d.State, "to": to, "ring": ring, "reason": reason, "counts": d.Counts}}); err != nil {
			return err
		}
		if action == "advance" {
			if err := s.ensureTargetsForDeployment(ctx, tx, tenantID, id); err != nil {
				return err
			}
		}
		if action == "advance" || action == "resume" {
			if err := s.evaluate(ctx, tx, tenantID, id, -1); err != nil {
				return err
			}
		}
		out, err = s.getDeploymentCounted(ctx, tx, id)
		return err
	})
	return out, err
}

// --- targeting and scope --------------------------------------------------

// ringFor returns the first ring whose groups match the endpoint, or -1.
func ringFor(rings []Ring, groups []string, endpointID string) int {
	gs := map[string]bool{"endpoint:" + endpointID: true}
	for _, g := range groups {
		gs[g] = true
	}
	for i, r := range rings {
		for _, g := range r.Groups {
			if g == "all" || gs[g] {
				return i
			}
		}
	}
	return -1
}

// listEndpoints returns the tenant's endpoints with their inventory.
func listEndpoints(ctx context.Context, tx pgx.Tx) ([]Endpoint, error) {
	return listEndpointsWhere(ctx, tx, "")
}

// listEndpointsWhere is listEndpoints narrowed by a condition on e (patch_endpoints).
func listEndpointsWhere(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Endpoint, error) {
	if where != "" {
		where = " where " + where
	}
	// The fleet ring is read live from the device row, so pinning a machine
	// to the pilot ring takes effect for the next deployment without waiting
	// for the device to sync.
	rows, err := tx.Query(ctx, `
		select e.endpoint_id, e.hostname, e.os, e.os_version, e.build, e.arch, e.groups, e.site, e.edition,
		       e.agent_version, e.inventory_at, e.retired_at, e.inventory, coalesce(dv.rollout_ring::int, -1),
		       coalesce((select t.tag = 'server' from device_remote_tags t where t.device_id = dv.id), false),
		       e.reboot_pending <> 0, e.reboot_pending_since, e.reboot_deferrals, e.reboot_forced_at, e.last_seen,
		       e.criticality, e.native_sources
		from patch_endpoints e
		  left join devices dv on dv.id::text = e.endpoint_id`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Endpoint
	for rows.Next() {
		var e Endpoint
		var groups, inv, native string
		if err := rows.Scan(&e.EndpointID, &e.Hostname, &e.OS, &e.OSVersion, &e.Build, &e.Arch, &groups, &e.Site,
			&e.Edition, &e.AgentVersion, &e.InventoryAt, &e.RetiredAt, &inv, &e.FleetRing, &e.Server,
			&e.RebootPending, &e.RebootPendingSince, &e.RebootDeferrals, &e.RebootForcedAt, &e.LastSeen, &e.Criticality, &native); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(groups), &e.Groups)
		json.Unmarshal([]byte(inv), &e.Inventory)
		json.Unmarshal([]byte(native), &e.NativeSources)
		out = append(out, e)
	}
	return out, rows.Err()
}

// supersedingKBs returns KBs that supersede kb, transitively, from the catalog.
func supersedingKBs(ctx context.Context, tx pgx.Tx, kb string) (map[string]bool, error) {
	out := map[string]bool{}
	if kb == "" {
		return out, nil
	}
	rows, err := tx.Query(ctx, `select kb, supersedes from patch_packages where kb != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[string][]string{}
	for rows.Next() {
		var pkb, sup string
		if err := rows.Scan(&pkb, &sup); err != nil {
			return nil, err
		}
		var ss []string
		json.Unmarshal([]byte(sup), &ss)
		for _, k := range ss {
			by[strings.ToUpper(k)] = append(by[strings.ToUpper(k)], strings.ToUpper(pkb))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	frontier := []string{strings.ToUpper(kb)}
	start := strings.ToUpper(kb)
	for len(frontier) > 0 && len(out) < 1000 {
		cur := frontier[0]
		frontier = frontier[1:]
		for _, k := range by[cur] {
			if k != start && !out[k] {
				out[k] = true
				frontier = append(frontier, k)
			}
		}
	}
	return out, nil
}

// ensureTargetsForDeployment creates any missing targets for d's scope.
func (s *Service) ensureTargetsForDeployment(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, depID string) error {
	eps, err := listEndpoints(ctx, tx)
	if err != nil {
		return err
	}
	d, err := getDeployment(ctx, tx, depID)
	if err != nil {
		return err
	}
	for _, e := range eps {
		if err := s.ensureTarget(ctx, tx, tenantID, d, e); err != nil {
			return err
		}
	}
	return nil
}

// ensureTarget creates one target for endpoint e in deployment d, deciding its
// initial state from applicability and verification-by-evidence.
func (s *Service) ensureTarget(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment, e Endpoint) error {
	if e.RetiredAt != "" {
		return nil
	}
	ring := ringFor(d.Rings, e.ringGroups(), e.EndpointID)
	if ring < 0 {
		return nil
	}
	if ok, err := inScope(ctx, tx, d.DeploymentID, e.EndpointID); err != nil {
		return err
	} else if !ok {
		return s.excludeFromScope(ctx, tx, tenantID, d, e, ring)
	}
	if ring > d.CurrentRing {
		return nil
	}
	var n int
	if err := tx.QueryRow(ctx, `select count(*) from patch_targets where deployment_id = $1 and endpoint_id = $2`, d.DeploymentID, e.EndpointID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	p, err := getPackage(ctx, tx, d.PackageID)
	if err != nil {
		return err
	}
	state, detail, evidence := "pending", "", ""
	if ok, why := applicable(p, e); !ok {
		state, detail = "not_applicable", why
	} else if why := nativeUnavailable(p, e); why != "" {
		state, detail = "not_applicable", why
	} else if why := configMgrOwns(ctx, tx, p, e); why != "" {
		state, detail = "not_applicable", why
	} else if e.InventoryAt != "" {
		sup, err := supersedingKBs(ctx, tx, p.KB)
		if err != nil {
			return err
		}
		os := osFacts(e.OSVersion, e.Build)
		os.Arch = e.Arch
		if ok, why, ev := presentOn(e.Inventory, os, p, sup); ok {
			state, detail, evidence = "verified", "already present: "+why, ev
		}
	}
	if _, err := tx.Exec(ctx, `
		insert into patch_targets (tenant_id, deployment_id, endpoint_id, package_id, ring, state, detail, updated_at, evidence)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		tenantID, d.DeploymentID, e.EndpointID, d.PackageID, ring, state, detail, s.nowStr(), evidence); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "target." + state, ObjectType: "target", ObjectID: d.DeploymentID + "/" + e.EndpointID, PackageID: d.PackageID,
		Details: map[string]any{"hostname": e.Hostname, "ring": ring, "detail": detail}})
}

// --- evaluation (auto-pause / auto-advance / complete) --------------------

// evaluate drives the staged-rollout engine. failRing -1 = no new failure;
// else that ring's failure threshold is checked (auto-pause). The auto-pause
// UPDATE is guarded by state = 'active', so a second replica's update affects
// zero rows and cannot re-pause or race.
func (s *Service) evaluate(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, id string, failRing int) error {
	d, err := getDeployment(ctx, tx, id)
	if err != nil || d.State != "active" {
		return err
	}
	if failRing > d.CurrentRing {
		failRing = d.CurrentRing
	}

	count := func(ring int) (total, skipped, verified, exhausted, unhealthy, lost, restart, unverified int, err error) {
		c, err := ringCountsFor(ctx, tx, d, ring)
		return c.total, c.skipped, c.verified, c.exhausted, c.unhealthy, c.lost, c.restart, c.unverified, err
	}

	if failRing >= 0 {
		total, skipped, _, exhausted, unhealthy, lost, _, unverified, err := count(failRing)
		if err != nil {
			return err
		}
		considered := total - skipped
		if bad := exhausted + unhealthy + lost + unverified; considered > 0 && bad*100 > d.MaxFailurePct*considered {
			return s.autoPause(ctx, tx, tenantID, d, fmt.Sprintf(
				"auto-pause: %d/%d endpoints failed (%d install, %d health check, %d lost after install, %d not confirmed by inventory) in ring %q (threshold %d%%)",
				bad, considered, exhausted, unhealthy, lost, unverified, d.Rings[failRing].Name, d.MaxFailurePct))
		}
	}

	total, skipped, verified, exhausted, unhealthy, lost, restart, unverified, err := count(d.CurrentRing)
	if err != nil {
		return err
	}
	// A deployment with a promotion gate (fleet rings, a soak or a success
	// threshold; fleetrings.go) widens when the gate passes rather than when
	// every target of the ring has finished, so one laptop in a drawer does
	// not hold a whole ring. Its last ring completes like any other's.
	if d.gated() && d.CurrentRing < len(d.Rings)-1 {
		c := ringCounts{total: total, skipped: skipped, verified: verified, exhausted: exhausted,
			unhealthy: unhealthy, lost: lost, restart: restart, unverified: unverified}
		p, err := s.assessTx(ctx, tx, d, c)
		if err != nil {
			return err
		}
		if p.Promote {
			if p.Skipped {
				// The record that nothing soaked here: no machine in the
				// ring needed the patch.
				if err := s.audit(ctx, tx, tenantID, ev{Actor: rollout.SkippedBy, Action: "deployment.ring_skipped",
					ObjectType: "deployment", ObjectID: d.DeploymentID, PackageID: d.PackageID,
					Details: map[string]any{"reason": rollout.SkippedNoDevices, "ring": d.CurrentRing,
						"ring_name": d.Rings[d.CurrentRing].Name, "deployment": d.Name,
						"machines_in_ring": total, "not_needing_patch": skipped}}); err != nil {
					return err
				}
			}
			return s.autoAdvance(ctx, tx, tenantID, d)
		}
		return nil
	}
	// Two-phase states (assigned, downloading, staged, deferred, installing,
	// installed) are deliberately not terminal: a ring is not finished while a
	// package is staged but not installed, nor before inventory verifies it.
	terminal := skipped + verified + exhausted
	advanceable := d.AutoAdvance && d.CurrentRing < len(d.Rings)-1 && terminal+restart == total
	if terminal != total && !advanceable {
		return nil
	}
	if d.AutoAdvance && (total > 0 || d.CurrentRing > 0) && d.CurrentRing < len(d.Rings)-1 {
		considered := total - skipped
		if bad := exhausted + unhealthy + lost + unverified; considered > 0 && bad*100 > d.MaxFailurePct*considered {
			return nil // stayed over threshold: wait for an operator
		}
		return s.autoAdvance(ctx, tx, tenantID, d)
	}

	reason := ""
	if d.CurrentRing == len(d.Rings)-1 && total > 0 {
		reason = "all targets in final ring finished"
	} else {
		done, err := s.remainingRingsEmpty(ctx, tx, d)
		if err != nil {
			return err
		}
		if done && d.CurrentRing == 0 && total == 0 {
			reason = "no endpoint was in the ring groups when it was approved (the approved scope is empty)"
		} else if done {
			reason = "all targets finished; remaining rings have no endpoints"
		}
	}
	if reason != "" {
		if err := s.fillCounts(ctx, tx, &d); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update patch_deployments set state = 'completed', state_reason = $2, updated_at = $3
			where deployment_id = $1 and state = 'active'`, id, reason, s.nowStr()); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.completed", ObjectType: "deployment", ObjectID: id, PackageID: d.PackageID,
			Details: map[string]any{"counts": d.Counts}})
	}
	return nil
}

func (s *Service) autoAdvance(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment) error {
	ring := d.CurrentRing + 1
	reason := fmt.Sprintf("ring %q finished within the failure threshold; started ring %q automatically", d.Rings[d.CurrentRing].Name, d.Rings[ring].Name)
	if err := s.fillCounts(ctx, tx, &d); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		update patch_deployments set current_ring = $2, state_reason = $3, updated_at = $4, ring_entered_at = $4
		where deployment_id = $1 and state = 'active'`, d.DeploymentID, ring, reason, s.nowStr()); err != nil {
		return err
	}
	if err := s.restorePulled(ctx, tx, d.DeploymentID, ring); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.advanced", ObjectType: "deployment", ObjectID: d.DeploymentID, PackageID: d.PackageID,
		Details: map[string]any{"ring": ring, "ring_name": d.Rings[ring].Name, "auto": true, "counts": d.Counts}}); err != nil {
		return err
	}
	d.CurrentRing = ring
	if err := s.ensureTargetsForDeployment(ctx, tx, tenantID, d.DeploymentID); err != nil {
		return err
	}
	return s.evaluate(ctx, tx, tenantID, d.DeploymentID, -1)
}

func (s *Service) autoPause(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment, reason string) error {
	tag, err := tx.Exec(ctx, `
		update patch_deployments set state = 'paused', state_reason = $2, updated_at = $3
		where deployment_id = $1 and state = 'active'`, d.DeploymentID, reason, s.nowStr())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// A second replica already paused it: nothing to audit.
		return nil
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.auto_paused", ObjectType: "deployment", ObjectID: d.DeploymentID, PackageID: d.PackageID,
		Details: map[string]any{"reason": reason, "alert": "deployment_auto_paused"}})
}

// remainingRingsEmpty reports whether no endpoint of d's approved scope (still
// active) belongs to a ring after the current one.
func (s *Service) remainingRingsEmpty(ctx context.Context, tx pgx.Tx, d Deployment) (bool, error) {
	if d.CurrentRing >= len(d.Rings)-1 {
		return true, nil
	}
	rows, err := tx.Query(ctx, `
		select e.endpoint_id, e.groups, coalesce(dv.rollout_ring::int, -1),
		       coalesce((select t.tag = 'server' from device_remote_tags t where t.device_id = dv.id), false)
		from patch_deployment_scope s
		  join patch_endpoints e on e.endpoint_id = s.endpoint_id
		  left join devices dv on dv.id::text = e.endpoint_id
		where s.deployment_id = $1 and s.in_scope = true and e.retired_at = ''`, d.DeploymentID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Endpoint
		var gs string
		if err := rows.Scan(&e.EndpointID, &gs, &e.FleetRing, &e.Server); err != nil {
			return false, err
		}
		json.Unmarshal([]byte(gs), &e.Groups)
		if ringFor(d.Rings, e.ringGroups(), e.EndpointID) > d.CurrentRing {
			return false, nil
		}
	}
	return true, rows.Err()
}
