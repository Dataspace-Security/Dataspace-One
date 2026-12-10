package servers

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// fakeStore keeps one cluster and its runs in memory.
type fakeStore struct {
	cluster store.ServerCluster
	edges   [][2]uuid.UUID
	runs    map[uuid.UUID]*store.RollingRun
	now     time.Time
}

func (f *fakeStore) GetCluster(context.Context, uuid.UUID, uuid.UUID) (store.ServerCluster, error) {
	return f.cluster, nil
}
func (f *fakeStore) DependencyEdgesAmong(context.Context, uuid.UUID, []uuid.UUID) ([][2]uuid.UUID, error) {
	return f.edges, nil
}
func (f *fakeStore) CreateRollingRun(_ context.Context, _ uuid.UUID, r store.RollingRun) (store.RollingRun, error) {
	r.State = store.RunPendingApproval
	for i := range r.Steps {
		r.Steps[i].Position, r.Steps[i].State = i, store.StepPending
	}
	f.runs[r.ID] = &r
	return r, nil
}
func (f *fakeStore) GetRollingRun(_ context.Context, _ uuid.UUID, id uuid.UUID) (store.RollingRun, error) {
	r := *f.runs[id]
	r.Steps = append([]store.RollingStep(nil), r.Steps...)
	for i := range r.Steps {
		for _, m := range f.cluster.Members {
			if m.DeviceID == r.Steps[i].DeviceID {
				r.Steps[i].LastSeen = m.LastSeen
			}
		}
	}
	return r, nil
}
func (f *fakeStore) SetRollingRun(_ context.Context, _ uuid.UUID, id uuid.UUID, state string, index int, detail string) error {
	r := f.runs[id]
	r.State, r.CurrentIndex, r.Detail = state, index, detail
	return nil
}
func (f *fakeStore) SetRollingStep(_ context.Context, _ uuid.UUID, id uuid.UUID, pos int, u store.StepUpdate) error {
	s := &f.runs[id].Steps[pos]
	s.State, s.Detail = u.State, u.Detail
	if u.PreRunID != nil {
		s.PreRunID = u.PreRunID
	}
	if u.PostRunID != nil {
		s.PostRunID = u.PostRunID
	}
	if u.Started {
		t := f.now
		s.StartedAt = &t
	}
	return nil
}
func (f *fakeStore) ClaimRollingRuns(context.Context, time.Duration) ([]store.RunRef, error) {
	var out []store.RunRef
	for id := range f.runs {
		out = append(out, store.RunRef{ID: id})
	}
	return out, nil
}
func (f *fakeStore) ReleaseRollingRun(context.Context, uuid.UUID, uuid.UUID) error { return nil }

// fakePatch is one deployment.
type fakePatch struct {
	dep     patch.Deployment
	targets map[string]*patch.Target
	created patch.NewDeployment
}

func (p *fakePatch) CreateDeployment(_ context.Context, _ uuid.UUID, _ string, n patch.NewDeployment) (patch.Deployment, error) {
	p.created = n
	p.dep = patch.Deployment{NewDeployment: n, DeploymentID: "dep-1", State: "pending_approval"}
	return p.dep, nil
}
func (p *fakePatch) GetDeployment(context.Context, uuid.UUID, string) (patch.Deployment, []patch.Target, error) {
	var ts []patch.Target
	for _, t := range p.targets {
		ts = append(ts, *t)
	}
	return p.dep, ts, nil
}
func (p *fakePatch) RetryFailed(context.Context, uuid.UUID, string, string) (int, error) {
	n := 0
	for _, t := range p.targets {
		if t.State == patch.StateFailed {
			t.State, t.Detail = patch.StateAssigned, ""
			n++
		}
	}
	return n, nil
}

func (p *fakePatch) DeploymentAction(_ context.Context, _ uuid.UUID, _, _, action, _ string) (patch.Deployment, error) {
	switch action {
	case "advance":
		p.dep.CurrentRing++
		ring := p.dep.Rings[p.dep.CurrentRing]
		id := ring.Groups[0][len("endpoint:"):]
		p.targets[id] = &patch.Target{EndpointID: id, State: patch.StateAssigned}
	case "cancel":
		p.dep.State = "cancelled"
	}
	return p.dep, nil
}

// fakeHooks records script runs; results are set by the test.
type fakeHooks struct {
	started []string
	results map[uuid.UUID][2]bool // done, ok
}

func (h *fakeHooks) Start(_ context.Context, _ uuid.UUID, script, device uuid.UUID, _ string) (uuid.UUID, error) {
	id := uuid.New()
	h.started = append(h.started, fmt.Sprintf("%s@%s", script.String()[:4], device.String()[:4]))
	h.results[id] = [2]bool{false, false}
	return id, nil
}
func (h *fakeHooks) Result(_ context.Context, _ uuid.UUID, id uuid.UUID) (bool, bool, string, error) {
	r := h.results[id]
	return r[0], r[1], "exit 1", nil
}

func dev(n byte) uuid.UUID { return uuid.UUID{n, n, n, n} }

func setup(t *testing.T, minHealthy int) (*Service, *fakeStore, *fakePatch, *fakeHooks, uuid.UUID, uuid.UUID) {
	now := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	seen := now.Add(-time.Minute)
	pre, post := uuid.UUID{0xaa, 0xaa}, uuid.UUID{0xbb, 0xbb}
	checks, _ := json.Marshal([]patch.HealthCheck{{Type: "http_ok", Name: "http://localhost/health"}})
	fs := &fakeStore{now: now, runs: map[uuid.UUID]*store.RollingRun{}, cluster: store.ServerCluster{
		ID: uuid.New(), Name: "web", MinHealthy: minHealthy, HealthChecks: checks, HookTimeoutMinutes: 30,
		PreHookScriptID: &pre, PostHookScriptID: &post,
		Members: []store.ClusterMember{
			{DeviceID: dev(1), Hostname: "web-1", Position: 0, LastSeen: &seen},
			{DeviceID: dev(2), Hostname: "web-2", Position: 1, LastSeen: &seen},
			{DeviceID: dev(3), Hostname: "web-3", Position: 2, LastSeen: &seen},
		}}}
	fp := &fakePatch{targets: map[string]*patch.Target{}}
	fh := &fakeHooks{results: map[uuid.UUID][2]bool{}}
	s := New(fs, fp, fh, nil)
	s.SetClock(func() time.Time { return now })
	return s, fs, fp, fh, pre, post
}

func drive(t *testing.T, s *Service, id uuid.UUID) {
	t.Helper()
	for i := 0; i < 20; i++ {
		moved, err := s.Step(context.Background(), uuid.Nil, id)
		if err != nil {
			t.Fatal(err)
		}
		if !moved {
			return
		}
	}
}

func TestRollingRunPatchesOneMemberAtATimeWithHooks(t *testing.T) {
	s, fs, fp, fh, _, _ := setup(t, 1)
	// web-1 needs web-3 (its database, say): web-3 goes before it.
	fs.edges = [][2]uuid.UUID{{dev(1), dev(3)}}
	run, err := s.Start(context.Background(), uuid.Nil, fs.cluster.ID, "KB5050001", "monthly", "admin@x")
	if err != nil {
		t.Fatal(err)
	}
	if fp.created.AutoAdvance || fp.created.MaxConcurrent != 1 || len(fp.created.Rings) != 4 ||
		fp.created.Rings[0].Name != gateRing || fp.created.Rings[1].Name != "web-2" || len(fp.created.HealthChecks) != 1 {
		t.Fatalf("deployment = %+v", fp.created)
	}
	if run.Steps[1].DeviceID != dev(3) || run.Steps[2].DeviceID != dev(1) {
		t.Fatalf("order = %+v", run.Steps)
	}
	// Not approved yet: nothing moves.
	drive(t, s, run.ID)
	if fs.runs[run.ID].State != store.RunPendingApproval || len(fh.started) != 0 {
		t.Fatalf("moved before approval: %+v", fs.runs[run.ID])
	}
	fp.dep.State = "active"
	drive(t, s, run.ID)
	r := fs.runs[run.ID]
	if r.Steps[0].State != store.StepDraining || len(fh.started) != 1 || fp.dep.CurrentRing != 0 {
		t.Fatalf("drain did not start first: %+v ring %d", r.Steps[0], fp.dep.CurrentRing)
	}
	// Drain done: the member's ring opens, nobody else's.
	fh.results[*r.Steps[0].PreRunID] = [2]bool{true, true}
	drive(t, s, run.ID)
	if r.Steps[0].State != store.StepPatching || fp.dep.CurrentRing != 1 || len(fp.targets) != 1 {
		t.Fatalf("after drain: %+v ring %d", r.Steps[0], fp.dep.CurrentRing)
	}
	// Installed and verified, back online: undrain, then the next member.
	fp.targets[r.Steps[0].DeviceID.String()].State = patch.StateVerified
	drive(t, s, run.ID)
	if r.Steps[0].State != store.StepUndraining {
		t.Fatalf("undrain: %+v", r.Steps[0])
	}
	fh.results[*r.Steps[0].PostRunID] = [2]bool{true, true}
	drive(t, s, run.ID)
	if r.Steps[0].State != store.StepDone || r.CurrentIndex != 1 || r.Steps[1].State != store.StepDraining {
		t.Fatalf("next member: %+v", r)
	}
	// Finish the other two.
	for i := 1; i < 3; i++ {
		fh.results[*r.Steps[i].PreRunID] = [2]bool{true, true}
		drive(t, s, run.ID)
		fp.targets[r.Steps[i].DeviceID.String()].State = patch.StateVerified
		drive(t, s, run.ID)
		fh.results[*r.Steps[i].PostRunID] = [2]bool{true, true}
		drive(t, s, run.ID)
	}
	if r.State != store.RunCompleted || fp.dep.CurrentRing != 3 {
		t.Fatalf("run = %s ring %d", r.State, fp.dep.CurrentRing)
	}
}

func TestRollingRunWaitsForMinimumHealthy(t *testing.T) {
	s, fs, fp, fh, _, _ := setup(t, 2)
	run, _ := s.Start(context.Background(), uuid.Nil, fs.cluster.ID, "pkg", "r", "a")
	fp.dep.State = "active"
	// web-2 has been offline an hour: only one other member is in service.
	old := fs.now.Add(-time.Hour)
	fs.cluster.Members[1].LastSeen = &old
	drive(t, s, run.ID)
	r := fs.runs[run.ID]
	if r.State != store.RunWaitingHealthy || len(fh.started) != 0 {
		t.Fatalf("did not wait: %+v", r)
	}
	seen := fs.now
	fs.cluster.Members[1].LastSeen = &seen
	drive(t, s, run.ID)
	if r.State != store.RunRunning || r.Steps[0].State != store.StepDraining {
		t.Fatalf("did not resume: %+v", r)
	}
}

func TestRollingRunPausesOnFailure(t *testing.T) {
	s, fs, fp, fh, _, _ := setup(t, 1)
	run, _ := s.Start(context.Background(), uuid.Nil, fs.cluster.ID, "pkg", "r", "a")
	fp.dep.State = "active"
	drive(t, s, run.ID)
	r := fs.runs[run.ID]
	// A drain hook that fails: nothing installed, the run pauses.
	fh.results[*r.Steps[0].PreRunID] = [2]bool{true, false}
	drive(t, s, run.ID)
	if r.State != store.RunPaused || r.Steps[0].State != store.StepFailed || fp.dep.CurrentRing != 0 {
		t.Fatalf("drain failure: %+v ring %d", r, fp.dep.CurrentRing)
	}
	// Retry: the drain runs again, then a health check fails after install.
	if err := s.Retry(context.Background(), uuid.Nil, run.ID); err != nil {
		t.Fatal(err)
	}
	drive(t, s, run.ID)
	fh.results[*r.Steps[0].PreRunID] = [2]bool{true, true}
	drive(t, s, run.ID)
	fp.targets[dev(1).String()].State = patch.StateFailed
	fp.targets[dev(1).String()].Detail = "health_check_failed: http://localhost/health: answered 503"
	drive(t, s, run.ID)
	if r.State != store.RunPaused || r.Steps[0].State != store.StepFailed || r.CurrentIndex != 0 {
		t.Fatalf("health failure: %+v", r)
	}
	// Retrying after an install failure puts the member's target back in
	// the queue and starts the member again from its drain.
	if err := s.Retry(context.Background(), uuid.Nil, run.ID); err != nil {
		t.Fatal(err)
	}
	if fp.targets[dev(1).String()].State != patch.StateAssigned {
		t.Fatalf("target not requeued: %+v", fp.targets[dev(1).String()])
	}
	drive(t, s, run.ID)
	if r.State != store.RunRunning || r.Steps[0].State != store.StepDraining {
		t.Fatalf("after retry: %+v", r)
	}
	if err := s.Cancel(context.Background(), uuid.Nil, run.ID, "admin", "rolled back by hand"); err != nil {
		t.Fatal(err)
	}
	if r.State != store.RunCancelled || fp.dep.State != "cancelled" {
		t.Fatalf("cancel: %s %s", r.State, fp.dep.State)
	}
}

func TestOrderMembersBreaksCycles(t *testing.T) {
	ms := []store.ClusterMember{{DeviceID: dev(1), Position: 0}, {DeviceID: dev(2), Position: 1}, {DeviceID: dev(3), Position: 2}}
	out := OrderMembers(ms, [][2]uuid.UUID{{dev(1), dev(2)}, {dev(2), dev(1)}, {dev(3), dev(9)}})
	if len(out) != 3 || out[0].DeviceID != dev(3) || out[1].DeviceID != dev(1) {
		t.Fatalf("order = %+v", out)
	}
	out = OrderMembers(ms, [][2]uuid.UUID{{dev(1), dev(2)}, {dev(2), dev(3)}})
	if out[0].DeviceID != dev(3) || out[1].DeviceID != dev(2) || out[2].DeviceID != dev(1) {
		t.Fatalf("chain = %+v", out)
	}
}
