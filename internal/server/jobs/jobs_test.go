package jobs_test

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/jobs"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

func TestBackoffDoublesAndCaps(t *testing.T) {
	if got := jobs.Backoff(1); got != 30*time.Second {
		t.Fatalf("Backoff(1) = %s", got)
	}
	if got := jobs.Backoff(3); got != 2*time.Minute {
		t.Fatalf("Backoff(3) = %s", got)
	}
	if got := jobs.Backoff(40); got != time.Hour {
		t.Fatalf("Backoff(40) = %s", got)
	}
}

// One tenant with a deep backlog must not starve another: a claim takes at
// most perTenant jobs per tenant, and a higher priority goes first.
func TestClaimIsFairAcrossTenantsAndHonoursPriority(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	busy := env.NewTenant(t, "busy-bank")
	quiet := env.NewTenant(t, "quiet-nbfc")

	for range 20 {
		if _, err := env.DB.EnqueueJob(ctx, store.NewJob{TenantID: busy.ID, Kind: "test.work", Priority: store.JobPriorityNormal}); err != nil {
			t.Fatal(err)
		}
	}
	quietID, err := env.DB.EnqueueJob(ctx, store.NewJob{TenantID: quiet.ID, Kind: "test.work", Priority: store.JobPriorityNormal})
	if err != nil {
		t.Fatal(err)
	}
	urgentID, err := env.DB.EnqueueJob(ctx, store.NewJob{TenantID: busy.ID, Kind: "test.work", Priority: store.JobPriorityUrgent})
	if err != nil {
		t.Fatal(err)
	}

	got, err := env.DB.ClaimJobs(ctx, "w1", []string{"test.work"}, time.Minute, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("claimed %d, want 3", len(got))
	}
	if got[0].ID != urgentID {
		t.Fatalf("the urgent job must be first, got %+v", got[0])
	}
	var sawQuiet bool
	perTenant := map[string]int{}
	for _, j := range got {
		perTenant[j.TenantID.String()]++
		if j.ID == quietID {
			sawQuiet = true
		}
	}
	if !sawQuiet {
		t.Fatalf("the quiet tenant's only job waited behind the busy tenant's backlog: %+v", got)
	}
	if perTenant[busy.ID.String()] > 2 {
		t.Fatalf("busy tenant got %d jobs in one claim, cap is 2", perTenant[busy.ID.String()])
	}

	// A second replica claiming at the same moment sees none of these.
	again, err := env.DB.ClaimJobs(ctx, "w2", []string{"test.work"}, time.Minute, 50, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range again {
		for _, g := range got {
			if j.ID == g.ID {
				t.Fatalf("job %s leased twice", j.ID)
			}
		}
	}
}

func TestExpiredLeaseIsReclaimedAndOldHolderLosesIt(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	ten := env.NewTenant(t, "lease-co")
	id, err := env.DB.EnqueueJob(ctx, store.NewJob{TenantID: ten.ID, Kind: "test.lease"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := env.DB.ClaimJobs(ctx, "dead-replica", []string{"test.lease"}, 10*time.Millisecond, 1, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("claim: %v %d", err, len(first))
	}
	time.Sleep(50 * time.Millisecond)
	second, err := env.DB.ClaimJobs(ctx, "live-replica", []string{"test.lease"}, time.Minute, 1, 1)
	if err != nil || len(second) != 1 || second[0].ID != id || second[0].Attempts != 2 {
		t.Fatalf("lapsed lease not reclaimed: %v %+v", err, second)
	}
	if err := env.DB.CompleteJob(ctx, ten.ID, id, "dead-replica", nil); !errors.Is(err, store.ErrJobLeaseLost) {
		t.Fatalf("the old holder completed a job it no longer holds: %v", err)
	}
	if err := env.DB.CompleteJob(ctx, ten.ID, id, "live-replica", map[string]int{"ok": 1}); err != nil {
		t.Fatal(err)
	}
}

func TestRunnerRetriesThenDeadLettersAndPublishesDepth(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	ten := env.NewTenant(t, "runner-co")
	reg := metrics.New()
	r := jobs.New(env.DB, reg, slog.New(slog.DiscardHandler))

	var mu sync.Mutex
	ran := map[string]int{}
	r.Handle("test.ok", func(_ context.Context, j store.Job) (any, error) {
		mu.Lock()
		ran["ok"]++
		mu.Unlock()
		return map[string]string{"done": "yes"}, nil
	})
	r.Handle("test.bad", func(context.Context, store.Job) (any, error) {
		return nil, errors.New("upstream said no")
	})
	r.Handle("test.fatal", func(context.Context, store.Job) (any, error) {
		return nil, jobs.ErrPermanent
	})

	okID, _ := r.Enqueue(ctx, store.NewJob{TenantID: ten.ID, Kind: "test.ok"})
	badID, _ := r.Enqueue(ctx, store.NewJob{TenantID: ten.ID, Kind: "test.bad", MaxAttempts: 3})
	fatalID, _ := r.Enqueue(ctx, store.NewJob{TenantID: ten.ID, Kind: "test.fatal"})

	// Two passes: one tenant gets at most two jobs per claim (fairness), so
	// the third waits for the next round.
	for range 2 {
		if _, err := r.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if j, _ := env.DB.GetJob(ctx, ten.ID, okID); j.State != "succeeded" {
		t.Fatalf("ok job state = %s", j.State)
	}
	if j, _ := env.DB.GetJob(ctx, ten.ID, fatalID); j.State != "dead" {
		t.Fatalf("permanent failure state = %s, want dead", j.State)
	}
	j, _ := env.DB.GetJob(ctx, ten.ID, badID)
	if j.State != "queued" || !strings.Contains(j.LastError, "upstream said no") || j.RunAt.Before(time.Now().Add(20*time.Second)) {
		t.Fatalf("failed job should be queued for a backed-off retry: %+v", j)
	}

	r.PublishDepths(ctx)
	out := reg.Render()
	// The database may be shared with earlier runs, so depths are at least
	// what this test added rather than exactly it.
	for _, want := range []string{
		`(?m)^dssone_job_queue_depth\{kind="test.bad",state="queued"\} [1-9]`,
		`(?m)^dssone_job_queue_depth\{kind="test.fatal",state="dead"\} [1-9]`,
		`(?m)^dssone_jobs_dead_lettered_total\{kind="test.fatal"\} 1$`,
		`(?m)^dssone_patch_queue_depth\{state="pending"\} \d`,
		`(?m)^dssone_job_queue_oldest_seconds\{kind="test.bad"\} `,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("metrics missing %s\n%s", want, out)
		}
	}
}
