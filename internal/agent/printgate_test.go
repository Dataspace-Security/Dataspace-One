package agent_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/printgate"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// fakeQueue is a print queue: the jobs it was given, and what the gate did
// with each.
type fakeQueue struct {
	mu       sync.Mutex
	jobs     []printgate.Job
	held     map[string]bool
	released map[string]bool
	canceled map[string]bool
}

func (q *fakeQueue) Pending(context.Context) ([]printgate.Job, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []printgate.Job
	for _, j := range q.jobs {
		if q.released[j.ID] || q.canceled[j.ID] {
			continue
		}
		j.Held = q.held[j.ID]
		out = append(out, j)
	}
	return out, nil
}
func (q *fakeQueue) Hold(_ context.Context, j printgate.Job) error {
	q.mu.Lock()
	q.held[j.ID] = true
	q.mu.Unlock()
	return nil
}
func (q *fakeQueue) Release(_ context.Context, j printgate.Job) error {
	q.mu.Lock()
	q.released[j.ID] = true
	q.mu.Unlock()
	return nil
}
func (q *fakeQueue) Cancel(_ context.Context, j printgate.Job) error {
	q.mu.Lock()
	q.canceled[j.ID] = true
	q.mu.Unlock()
	return nil
}
func (q *fakeQueue) Wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
func (q *fakeQueue) Close() error { return nil }

func (q *fakeQueue) state(id string) (released, canceled bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.released[id], q.canceled[id]
}

// A print policy starts the gate. A job carrying restricted data is held and
// cancelled, an ordinary one released; the block is reported with the
// printer and the pages the gate counted.
func TestAPrintPolicyHoldsAndCancelsARestrictedJob(t *testing.T) {
	dir := t.TempDir()
	restricted := filepath.Join(dir, "d00007-001")
	ordinary := filepath.Join(dir, "d00008-001")
	if err := os.WriteFile(restricted, []byte("%!PS-Adobe-3.0\n%%Pages: 3\n(Aadhaar "+synthAadhaar(t)+") show showpage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ordinary, []byte("%!PS-Adobe-3.0\n%%Pages: 1\n(lunch menu) show showpage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := &fakeQueue{held: map[string]bool{}, released: map[string]bool{}, canceled: map[string]bool{},
		jobs: []printgate.Job{
			{ID: "7", Queue: "Home-Inkjet", Document: "customers", User: "priya", SpoolPath: restricted, Format: "application/postscript"},
			{ID: "8", Queue: "Home-Inkjet", Document: "menu", User: "priya", SpoolPath: ordinary, Format: "application/postscript"},
		}}
	defer agent.ReplacePrintSpooler(q)()

	h := newHarness(t)
	ctx := t.Context()
	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{TenantID: h.tenant.ID, Name: "no-pii-on-paper", Enabled: true, Severity: "high", EvalOrder: 100})
	if err != nil {
		t.Fatal(err)
	}
	doc := policy.PolicyDocument{
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.Print}},
			{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
		}},
		Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundles.Publish(ctx, h.tenant.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	h.start(t, cfg)

	waitFor(t, "the gate to settle both jobs", 90*time.Second, func() bool {
		_, c7 := q.state("7")
		r8, _ := q.state("8")
		return c7 && r8
	})
	if r7, _ := q.state("7"); r7 {
		t.Fatal("the restricted job was released")
	}
	waitFor(t, "the print block to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "print" && e.Enforced && e.DestinationDetail == "Home-Inkjet" && e.PrintPages == 3 {
				return true
			}
		}
		return false
	})
}
