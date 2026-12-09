// Package servers runs cluster-aware rolling patching (PRD 13).
//
// A rolling run patches the members of one declared cluster with one
// package, one member at a time:
//
//  1. Before a member is taken out of service, the run checks that at least
//     the cluster's min_healthy other members are in service (online in the
//     last 15 minutes and not themselves part-way through a step). If not,
//     it waits (waiting_healthy) and checks again.
//  2. The pre hook, a signed library script, runs on the member: it drains
//     the member from its load balancer (HAProxy's runtime API, an NGINX
//     upstream, an F5 pool member -- whatever the script does).
//  3. The member's ring of the run's patch deployment is opened. The
//     deployment carries the cluster's health checks (service, port,
//     process, local HTTP, database), which the agent runs after the update
//     and its restart.
//  4. When the member's target is verified and healthy, the post hook puts
//     it back in service, and the run moves to the next member.
//
// Any failure -- a hook that does not exit 0 or does not finish in time, an
// install that fails, a health check that fails -- pauses the run with the
// member as it is (possibly drained) and says so; an operator decides.
//
// Members are ordered by their declared and observed dependencies, so a
// server is patched (and restarted) before the servers that depend on it:
// the database before the application servers that use it. Within that, the
// cluster's own member order holds.
//
// The patch deployment is created once, waits for approval like every
// deployment, and has auto-advance off: its first ring is an empty gate,
// and each further ring is one member, opened by the run. So everything
// that governs a deployment (approval, the halt switch, separation of
// duties, the audit trail, the failure threshold) governs a rolling run.
package servers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Patcher is the part of the patch service a run uses.
type Patcher interface {
	CreateDeployment(ctx context.Context, tenantID uuid.UUID, actor string, n patch.NewDeployment) (patch.Deployment, error)
	GetDeployment(ctx context.Context, tenantID uuid.UUID, id string) (patch.Deployment, []patch.Target, error)
	DeploymentAction(ctx context.Context, tenantID uuid.UUID, actor, id, action, reason string) (patch.Deployment, error)
	RetryFailed(ctx context.Context, tenantID uuid.UUID, actor, id string) (int, error)
}

// Hooks runs drain and undrain scripts.
type Hooks interface {
	// Start runs a library script on one device and returns the run id.
	Start(ctx context.Context, tenantID, scriptID, deviceID uuid.UUID, reason string) (uuid.UUID, error)
	// Result reports whether the script run is finished and succeeded.
	Result(ctx context.Context, tenantID, runID uuid.UUID) (done, ok bool, detail string, err error)
}

// Store is the storage a run uses.
type Store interface {
	GetCluster(ctx context.Context, tenantID, id uuid.UUID) (store.ServerCluster, error)
	DependencyEdgesAmong(ctx context.Context, tenantID uuid.UUID, devices []uuid.UUID) ([][2]uuid.UUID, error)
	CreateRollingRun(ctx context.Context, tenantID uuid.UUID, run store.RollingRun) (store.RollingRun, error)
	GetRollingRun(ctx context.Context, tenantID, id uuid.UUID) (store.RollingRun, error)
	SetRollingRun(ctx context.Context, tenantID, id uuid.UUID, state string, index int, detail string) error
	SetRollingStep(ctx context.Context, tenantID, runID uuid.UUID, position int, u store.StepUpdate) error
	ClaimRollingRuns(ctx context.Context, lease time.Duration) ([]store.RunRef, error)
	ReleaseRollingRun(ctx context.Context, tenantID, id uuid.UUID) error
}

// Actor is who the run acts as in the patch and script audit trails.
const Actor = "system:rolling-patch"

// onlineWithin is how recently a member must have been seen to count as in
// service.
const onlineWithin = 15 * time.Minute

// Service orchestrates rolling runs.
type Service struct {
	db    Store
	patch Patcher
	hooks Hooks
	log   *slog.Logger
	now   func() time.Time
}

// New builds the service. hooks may be nil when the script library is not
// configured; a cluster with hooks then cannot start a run.
func New(db Store, p Patcher, hooks Hooks, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{db: db, patch: p, hooks: hooks, log: log, now: time.Now}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// ErrNoMembers: a cluster with nothing to patch.
var ErrNoMembers = errors.New("servers: the cluster has no members")

// ErrNoHooks: the cluster has hooks but no script library is configured.
var ErrNoHooks = errors.New("servers: the cluster's drain hooks need the script library, which is not configured")

// OrderMembers puts members in patch order: a server before those that
// depend on it, the cluster's own order otherwise. edges are (from needs
// to). A dependency cycle is broken by the cluster's order.
func OrderMembers(members []store.ClusterMember, edges [][2]uuid.UUID) []store.ClusterMember {
	sorted := append([]store.ClusterMember(nil), members...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Position < sorted[j].Position })
	needs := map[uuid.UUID]map[uuid.UUID]bool{}
	for _, e := range edges {
		if needs[e[0]] == nil {
			needs[e[0]] = map[uuid.UUID]bool{}
		}
		needs[e[0]][e[1]] = true
	}
	placed := map[uuid.UUID]bool{}
	var out []store.ClusterMember
	for len(out) < len(sorted) {
		progressed := false
		for _, m := range sorted {
			if placed[m.DeviceID] {
				continue
			}
			ready := true
			for dep := range needs[m.DeviceID] {
				if !placed[dep] && inMembers(sorted, dep) {
					ready = false
					break
				}
			}
			if ready {
				placed[m.DeviceID] = true
				out = append(out, m)
				progressed = true
				break
			}
		}
		if !progressed {
			// A cycle: take the first unplaced member in cluster order.
			for _, m := range sorted {
				if !placed[m.DeviceID] {
					placed[m.DeviceID] = true
					out = append(out, m)
					break
				}
			}
		}
	}
	return out
}

func inMembers(ms []store.ClusterMember, id uuid.UUID) bool {
	for _, m := range ms {
		if m.DeviceID == id {
			return true
		}
	}
	return false
}

// ringPrefix names the run's empty first ring.
const gateRing = "Drain gate"

// Start creates a run for a cluster and package: the patch deployment (it
// waits for approval) and the run's steps in patch order.
func (s *Service) Start(ctx context.Context, tenantID, clusterID uuid.UUID, packageID, reason, by string) (store.RollingRun, error) {
	c, err := s.db.GetCluster(ctx, tenantID, clusterID)
	if err != nil {
		return store.RollingRun{}, err
	}
	if len(c.Members) == 0 {
		return store.RollingRun{}, ErrNoMembers
	}
	if (c.PreHookScriptID != nil || c.PostHookScriptID != nil) && s.hooks == nil {
		return store.RollingRun{}, ErrNoHooks
	}
	ids := make([]uuid.UUID, 0, len(c.Members))
	for _, m := range c.Members {
		ids = append(ids, m.DeviceID)
	}
	edges, err := s.db.DependencyEdgesAmong(ctx, tenantID, ids)
	if err != nil {
		return store.RollingRun{}, err
	}
	ordered := OrderMembers(c.Members, edges)
	runID := store.NewID()
	rings := []patch.Ring{{Name: gateRing, Groups: []string{"rolling:" + runID.String()}}}
	for _, m := range ordered {
		rings = append(rings, patch.Ring{Name: m.Hostname, Groups: []string{"endpoint:" + m.DeviceID.String()}})
	}
	var checks []patch.HealthCheck
	if len(c.HealthChecks) > 0 {
		if err := json.Unmarshal(c.HealthChecks, &checks); err != nil {
			return store.RollingRun{}, fmt.Errorf("servers: the cluster's health checks: %w", err)
		}
	}
	dep, err := s.patch.CreateDeployment(ctx, tenantID, by, patch.NewDeployment{
		PackageID: packageID, Name: fmt.Sprintf("Rolling: %s on cluster %s", packageID, c.Name),
		Rings: rings, RingMode: patch.RingModeGroups, Justification: reason,
		// The run opens each ring itself, after the drain hook.
		AutoAdvance: false, MaxConcurrent: 1, MaxFailurePct: 0, MaxRetries: 0,
		// The run is the change window; members are not deferred by a
		// person at the console of a server.
		IgnoreWindows: true, AdminOnly: true,
		HealthChecks: checks,
	})
	if err != nil {
		return store.RollingRun{}, err
	}
	run := store.RollingRun{ID: runID, ClusterID: c.ID, PackageID: packageID, DeploymentID: dep.DeploymentID,
		Reason: reason, CreatedBy: by}
	for _, m := range ordered {
		run.Steps = append(run.Steps, store.RollingStep{DeviceID: m.DeviceID, Hostname: m.Hostname})
	}
	return s.db.CreateRollingRun(ctx, tenantID, run)
}

// Cancel stops a run and cancels its deployment; a member that was drained
// stays drained (the post hook is not run on a cancel).
func (s *Service) Cancel(ctx context.Context, tenantID, runID uuid.UUID, by, reason string) error {
	run, err := s.db.GetRollingRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	if run.State == store.RunCompleted || run.State == store.RunCancelled {
		return fmt.Errorf("servers: the run is already %s", run.State)
	}
	if _, err := s.patch.DeploymentAction(ctx, tenantID, by, run.DeploymentID, "cancel", reason); err != nil {
		s.log.Warn("rolling run: cancel deployment", "err", err, "run", runID)
	}
	return s.db.SetRollingRun(ctx, tenantID, runID, store.RunCancelled, run.CurrentIndex, "Cancelled by "+by+": "+reason)
}

// Retry takes a paused run back to its current member, from the start of
// that member's step.
func (s *Service) Retry(ctx context.Context, tenantID, runID uuid.UUID) error {
	run, err := s.db.GetRollingRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	if run.State != store.RunPaused {
		return fmt.Errorf("servers: only a paused run can be retried (this one is %s)", run.State)
	}
	// A failed install pauses the deployment itself (its failure threshold
	// is zero); retrying the member resumes it.
	if _, err := s.patch.RetryFailed(ctx, tenantID, Actor, run.DeploymentID); err != nil {
		s.log.Warn("rolling run: retry failed targets", "err", err, "run", runID)
	}
	if dep, _, err := s.patch.GetDeployment(ctx, tenantID, run.DeploymentID); err == nil && dep.State == "paused" {
		if _, err := s.patch.DeploymentAction(ctx, tenantID, Actor, run.DeploymentID, "resume", "Rolling run retried"); err != nil {
			return err
		}
	}
	if run.CurrentIndex < len(run.Steps) {
		if err := s.db.SetRollingStep(ctx, tenantID, runID, run.CurrentIndex, store.StepUpdate{State: store.StepPending}); err != nil {
			return err
		}
	}
	return s.db.SetRollingRun(ctx, tenantID, runID, store.RunRunning, run.CurrentIndex, "Retried")
}

// Tick moves every run that can move. Safe on every replica: runs are
// leased.
func (s *Service) Tick(ctx context.Context) error {
	refs, err := s.db.ClaimRollingRuns(ctx, 2*time.Minute)
	if err != nil {
		return err
	}
	for _, r := range refs {
		for i := 0; i < 6; i++ { // a few transitions per tick, then let others in
			moved, err := s.Step(ctx, r.TenantID, r.ID)
			if err != nil {
				s.log.Warn("rolling run", "run", r.ID, "err", err)
				break
			}
			if !moved {
				break
			}
		}
		_ = s.db.ReleaseRollingRun(ctx, r.TenantID, r.ID)
	}
	return nil
}

// Step makes at most one transition of one run and reports whether it did.
func (s *Service) Step(ctx context.Context, tenantID, runID uuid.UUID) (bool, error) {
	run, err := s.db.GetRollingRun(ctx, tenantID, runID)
	if err != nil {
		return false, err
	}
	switch run.State {
	case store.RunCompleted, store.RunCancelled, store.RunPaused:
		return false, nil
	}
	dep, targets, err := s.patch.GetDeployment(ctx, tenantID, run.DeploymentID)
	if err != nil {
		return false, err
	}
	switch dep.State {
	case "pending_approval":
		return false, nil
	case "cancelled", "rejected":
		return true, s.db.SetRollingRun(ctx, tenantID, runID, store.RunCancelled, run.CurrentIndex, "The patch deployment was "+dep.State+".")
	case "paused":
		return true, s.pause(ctx, run, "The patch deployment is paused: "+dep.StateReason)
	}
	if run.State == store.RunPendingApproval {
		return true, s.db.SetRollingRun(ctx, tenantID, runID, store.RunRunning, run.CurrentIndex, "Approved; starting.")
	}
	if run.CurrentIndex >= len(run.Steps) {
		return true, s.db.SetRollingRun(ctx, tenantID, runID, store.RunCompleted, run.CurrentIndex, "Every member patched.")
	}
	c, err := s.db.GetCluster(ctx, tenantID, run.ClusterID)
	if err != nil {
		return false, err
	}
	step := run.Steps[run.CurrentIndex]
	now := s.now()
	timeout := time.Duration(c.HookTimeoutMinutes) * time.Minute
	switch step.State {
	case store.StepPending:
		if ok, why := s.enoughHealthy(run, c, now); !ok {
			if run.State == store.RunWaitingHealthy && run.Detail == why {
				return false, nil
			}
			return true, s.db.SetRollingRun(ctx, tenantID, runID, store.RunWaitingHealthy, run.CurrentIndex, why)
		}
		if run.State == store.RunWaitingHealthy {
			if err := s.db.SetRollingRun(ctx, tenantID, runID, store.RunRunning, run.CurrentIndex, ""); err != nil {
				return false, err
			}
		}
		if c.PreHookScriptID != nil {
			id, err := s.hooks.Start(ctx, tenantID, *c.PreHookScriptID, step.DeviceID,
				fmt.Sprintf("Rolling patch %s: drain %s before its update", run.PackageID, step.Hostname))
			if err != nil {
				return true, s.fail(ctx, run, step, "The drain hook could not start: "+err.Error())
			}
			return true, s.db.SetRollingStep(ctx, tenantID, runID, step.Position, store.StepUpdate{
				State: store.StepDraining, PreRunID: &id, Started: true, Detail: "Draining"})
		}
		return true, s.openRing(ctx, run, step, dep, true)
	case store.StepDraining:
		done, ok, detail, err := s.hooks.Result(ctx, tenantID, *step.PreRunID)
		if err != nil {
			return false, err
		}
		if !done {
			if step.StartedAt != nil && now.Sub(*step.StartedAt) > timeout {
				return true, s.fail(ctx, run, step, "The drain hook did not finish in time; nothing was installed on this member.")
			}
			return false, nil
		}
		if !ok {
			return true, s.fail(ctx, run, step, "The drain hook failed; nothing was installed on this member. "+detail)
		}
		return true, s.openRing(ctx, run, step, dep, false)
	case store.StepPatching:
		t := targetFor(targets, step.DeviceID)
		if t == nil {
			return false, nil
		}
		switch {
		case t.Health == "failed":
			return true, s.fail(ctx, run, step, "Health checks failed after the update: "+t.HealthDetail)
		case t.State == patch.StateFailed && strings.HasPrefix(t.Detail, "health_check_failed:"):
			return true, s.fail(ctx, run, step, "Health checks failed after the update: "+strings.TrimPrefix(t.Detail, "health_check_failed:"))
		case t.State == patch.StateFailed, t.State == patch.StateLostAfterInstall:
			return true, s.fail(ctx, run, step, "The update did not install: "+t.Detail)
		case t.State == patch.StateVerified, t.State == patch.StateNotApplicable, t.State == patch.StateException:
			// Back after its restart?
			if t.State == patch.StateVerified && (step.LastSeen == nil || now.Sub(*step.LastSeen) > onlineWithin) {
				return false, nil
			}
			if c.PostHookScriptID != nil {
				id, err := s.hooks.Start(ctx, tenantID, *c.PostHookScriptID, step.DeviceID,
					fmt.Sprintf("Rolling patch %s: return %s to service", run.PackageID, step.Hostname))
				if err != nil {
					return true, s.fail(ctx, run, step, "The undrain hook could not start: "+err.Error())
				}
				return true, s.db.SetRollingStep(ctx, tenantID, runID, step.Position, store.StepUpdate{
					State: store.StepUndraining, PostRunID: &id, Detail: "Returning to service"})
			}
			return true, s.finish(ctx, run, step)
		}
		return false, nil
	case store.StepUndraining:
		done, ok, detail, err := s.hooks.Result(ctx, tenantID, *step.PostRunID)
		if err != nil {
			return false, err
		}
		if !done {
			if step.FinishedAt == nil && step.StartedAt != nil && now.Sub(*step.StartedAt) > 4*timeout {
				return true, s.fail(ctx, run, step, "The undrain hook did not finish in time; the member is updated but may still be drained.")
			}
			return false, nil
		}
		if !ok {
			return true, s.fail(ctx, run, step, "The undrain hook failed; the member is updated but may still be drained. "+detail)
		}
		return true, s.finish(ctx, run, step)
	case store.StepDone:
		return true, s.db.SetRollingRun(ctx, tenantID, runID, store.RunRunning, run.CurrentIndex+1, "")
	}
	return false, nil
}

// enoughHealthy: taking this member out must leave min_healthy members in
// service.
func (s *Service) enoughHealthy(run store.RollingRun, c store.ServerCluster, now time.Time) (bool, string) {
	busy := map[uuid.UUID]bool{}
	for _, st := range run.Steps {
		if st.State == store.StepDraining || st.State == store.StepPatching || st.State == store.StepUndraining || st.State == store.StepFailed {
			busy[st.DeviceID] = true
		}
	}
	current := run.Steps[run.CurrentIndex].DeviceID
	healthy := 0
	for _, m := range c.Members {
		if m.DeviceID == current || busy[m.DeviceID] {
			continue
		}
		if m.LastSeen != nil && now.Sub(*m.LastSeen) <= onlineWithin {
			healthy++
		}
	}
	if healthy < c.MinHealthy {
		return false, fmt.Sprintf("Waiting: %d other member(s) in service, the cluster needs %d while one is patched.", healthy, c.MinHealthy)
	}
	return true, ""
}

// openRing opens the member's ring: ring 0 is the gate, member i is ring
// i+1. advance is skipped when the deployment is already there (a retried
// step).
func (s *Service) openRing(ctx context.Context, run store.RollingRun, step store.RollingStep, dep patch.Deployment, start bool) error {
	if dep.CurrentRing < step.Position+1 {
		if _, err := s.patch.DeploymentAction(ctx, run.TenantID, Actor, run.DeploymentID, "advance", ""); err != nil {
			return s.fail(ctx, run, step, "The member's update could not be released: "+err.Error())
		}
	}
	return s.db.SetRollingStep(ctx, run.TenantID, run.ID, step.Position, store.StepUpdate{
		State: store.StepPatching, Started: start, Detail: "Installing"})
}

func (s *Service) finish(ctx context.Context, run store.RollingRun, step store.RollingStep) error {
	if err := s.db.SetRollingStep(ctx, run.TenantID, run.ID, step.Position, store.StepUpdate{
		State: store.StepDone, Finished: true, Detail: "Updated, healthy and back in service"}); err != nil {
		return err
	}
	return s.db.SetRollingRun(ctx, run.TenantID, run.ID, store.RunRunning, run.CurrentIndex+1, "")
}

func (s *Service) fail(ctx context.Context, run store.RollingRun, step store.RollingStep, why string) error {
	if err := s.db.SetRollingStep(ctx, run.TenantID, run.ID, step.Position, store.StepUpdate{
		State: store.StepFailed, Finished: true, Detail: why}); err != nil {
		return err
	}
	return s.pause(ctx, run, step.Hostname+": "+why)
}

func (s *Service) pause(ctx context.Context, run store.RollingRun, why string) error {
	s.log.Warn("rolling run paused", "run", run.ID, "why", why)
	return s.db.SetRollingRun(ctx, run.TenantID, run.ID, store.RunPaused, run.CurrentIndex, why)
}

func targetFor(ts []patch.Target, device uuid.UUID) *patch.Target {
	for i := range ts {
		if ts[i].EndpointID == device.String() {
			return &ts[i]
		}
	}
	return nil
}

// RunLoop ticks every interval until ctx ends.
func (s *Service) RunLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.Tick(ctx); err != nil {
			s.log.Warn("rolling runs", "err", err)
		}
	}
}
