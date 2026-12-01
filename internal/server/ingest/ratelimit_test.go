package ingest_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// batchOf builds n distinct, otherwise-valid events -- enough to spend a
// rate-limit budget without caring what happens to any one of them.
func (h *harness) batchOf(n int) []protocol.Event {
	events := make([]protocol.Event, n)
	for i := range events {
		events[i] = h.event(newEventID())
	}
	return events
}

// TestIngestRefusesATenantOverItsPerTenantRateLimit is ADR-0003's promised
// mitigation for a noisy tenant sharing a database with everyone else:
// nothing enforced it until checkIngestRateLimit existed.
func TestIngestRefusesATenantOverItsPerTenantRateLimit(t *testing.T) {
	h := newHarness(t)
	h.svc.SetIngestRateLimit(time.Minute, 5)
	ctx := context.Background()

	first, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(3)})
	if err != nil {
		t.Fatalf("first batch (3 of 5): %v", err)
	}
	if len(first.Accepted) != 3 {
		t.Fatalf("first batch accepted = %v, want 3", first.Accepted)
	}

	second, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(3)})
	if !errors.Is(err, ingest.ErrIngestRateLimited) {
		t.Fatalf("second batch (would be 6 of 5): err = %v, want ErrIngestRateLimited", err)
	}
	// Not the agent's mistake, and not acknowledged either way: a throttled
	// batch must stay spooled in full, the same as a storage failure, rather
	// than telling the agent to drop events it will be allowed to resend a
	// minute later.
	if len(second.Accepted) != 0 {
		t.Errorf("throttled batch accepted = %v, want none", second.Accepted)
	}
	if len(second.Rejected) != 0 {
		t.Errorf("throttled batch rejected = %v, want none -- rejection means permanently dropped", second.Rejected)
	}

	if got := h.metric(t, `dssone_ingest_throttled_total`); got != 1 {
		t.Errorf("dssone_ingest_throttled_total = %v, want 1", got)
	}
}

// TestIngestBackpressureIsSignalledBetweenTheSoftThresholdAndTheHardCap is the
// three-way classification the quota draws on one shared per-tenant window
// total: under the soft threshold a batch is accepted with no signal; over the
// soft threshold but at or under the hard cap it is accepted in full and the
// acknowledgement carries a backpressure flag with dssone_ingest_backpressure_total
// moving; over the hard cap it is refused with ErrIngestRateLimited and
// dssone_ingest_throttled_total moving, exactly as before any soft threshold
// existed. One counter drives both thresholds, so a batch is never counted
// once for the cap and again for the soft line.
func TestIngestBackpressureIsSignalledBetweenTheSoftThresholdAndTheHardCap(t *testing.T) {
	h := newHarness(t)
	// Hard cap 10; the soft threshold derives from it at 80% -> 8.
	h.svc.SetIngestQuota(10, 0)
	ctx := context.Background()

	// 5 of 10: under the soft threshold, accepted with no signal.
	under, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(5)})
	if err != nil {
		t.Fatalf("under-soft batch (5 of 10): %v", err)
	}
	if len(under.Accepted) != 5 {
		t.Fatalf("under-soft accepted = %v, want 5", under.Accepted)
	}
	if under.Backpressure {
		t.Error("under-soft batch raised backpressure; the tenant is well below the soft threshold")
	}
	if got := h.metric(t, `dssone_ingest_backpressure_total`); got != 0 {
		t.Errorf("dssone_ingest_backpressure_total = %v after an under-soft batch, want 0", got)
	}

	// 4 more -> running total 9: over the soft threshold (8) but under the
	// hard cap (10), so accepted in full WITH a backpressure signal.
	soft, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(4)})
	if err != nil {
		t.Fatalf("backpressure batch (total 9 of 10): %v", err)
	}
	if len(soft.Accepted) != 4 {
		t.Fatalf("backpressure batch accepted = %v, want 4 -- a backpressured batch is stored in full", soft.Accepted)
	}
	if !soft.Backpressure {
		t.Error("batch over the soft threshold did not raise backpressure")
	}
	if got := h.metric(t, `dssone_ingest_backpressure_total`); got != 1 {
		t.Errorf("dssone_ingest_backpressure_total = %v, want 1", got)
	}
	// The hard-reject counter must not have moved: backpressure is not a refusal.
	if got := h.metric(t, `dssone_ingest_throttled_total`); got != 0 {
		t.Errorf("dssone_ingest_throttled_total = %v after a backpressured batch, want 0", got)
	}

	// 2 more -> running total 11: over the hard cap, refused unchanged.
	hard, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(2)})
	if !errors.Is(err, ingest.ErrIngestRateLimited) {
		t.Fatalf("over-cap batch (total 11 of 10): err = %v, want ErrIngestRateLimited", err)
	}
	if len(hard.Accepted) != 0 || len(hard.Rejected) != 0 {
		t.Errorf("a refused batch must be acknowledged as neither accepted nor rejected, got %+v", hard)
	}
	if hard.Backpressure {
		t.Error("a hard-refused batch must not also carry a backpressure signal")
	}
	if got := h.metric(t, `dssone_ingest_throttled_total`); got != 1 {
		t.Errorf("dssone_ingest_throttled_total = %v, want 1", got)
	}
	// And the backpressure counter did not move on the refusal.
	if got := h.metric(t, `dssone_ingest_backpressure_total`); got != 1 {
		t.Errorf("dssone_ingest_backpressure_total = %v after a hard refusal, want it unchanged at 1", got)
	}
}

// TestIngestBurstDoesNotStoreRefusedEvents: a batch past the hard cap is
// not a partial write. None of its events are stored, and none are marked
// rejected, so the agent keeps them and retries.
func TestIngestBurstDoesNotStoreRefusedEvents(t *testing.T) {
	h := newHarness(t)
	h.svc.SetIngestRateLimit(time.Minute, 2)
	ctx := context.Background()

	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(2)}); err != nil {
		t.Fatalf("under the cap: %v", err)
	}
	burst := h.batchOf(20)
	ack, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: burst})
	if !errors.Is(err, ingest.ErrIngestRateLimited) {
		t.Fatalf("burst: err = %v, want ErrIngestRateLimited", err)
	}
	if len(ack.Accepted) != 0 || len(ack.Rejected) != 0 {
		t.Fatalf("burst ack = %+v, want nothing accepted or rejected", ack)
	}
	events, err := h.env.DB.ListEvents(ctx, h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("stored %d events, want only the 2 from before the burst", len(events))
	}
	kept := map[string]bool{}
	for _, e := range events {
		kept[e.EventID] = true
	}
	for _, ev := range burst {
		if kept[ev.EventID] {
			t.Fatalf("refused event %s was stored", ev.EventID)
		}
	}
}

// TestIngestRateLimitTenantsAreIndependent: the budget bounds load on shared
// infrastructure from one tenant, not the deployment as a whole. A noisy
// tenant tripping its own limit must not cost any other tenant a single
// event.
func TestIngestRateLimitTenantsAreIndependent(t *testing.T) {
	h := newHarness(t)
	h.svc.SetIngestRateLimit(time.Minute, 3)
	ctx := context.Background()

	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(3)}); err != nil {
		t.Fatalf("tenant A's first batch: %v", err)
	}
	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(1)}); !errors.Is(err, ingest.ErrIngestRateLimited) {
		t.Fatalf("tenant A's over-budget batch: err = %v, want ErrIngestRateLimited", err)
	}

	other := h.env.NewTenant(t, "beta-nbfc")
	otherDevice, err := h.env.DB.EnrollDevice(ctx, store.Device{
		TenantID: other.ID, MachineID: "MACHINE-B", Hostname: "b", OS: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}

	otherEvents := make([]protocol.Event, 3)
	for i := range otherEvents {
		ev := h.event(newEventID())
		ev.DeviceID = otherDevice.ID.String()
		otherEvents[i] = ev
	}
	ack, err := h.svc.Ingest(ctx, tenancy.Device{TenantID: other.ID, DeviceID: otherDevice.ID},
		protocol.EventBatch{Events: otherEvents})
	if err != nil {
		t.Fatalf("tenant B was throttled by tenant A's budget: %v", err)
	}
	if len(ack.Accepted) != 3 {
		t.Errorf("tenant B accepted = %v, want 3", ack.Accepted)
	}
}

// TestIngestRateLimitResetsAfterTheWindowRolls: the budget is a rolling
// window, not a permanent ban -- a tenant that was over budget a minute ago
// is not throttled forever.
func TestIngestRateLimitResetsAfterTheWindowRolls(t *testing.T) {
	h := newHarness(t)
	h.svc.SetIngestRateLimit(time.Minute, 3)
	ctx := context.Background()

	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(3)}); err != nil {
		t.Fatalf("first batch: %v", err)
	}
	if _, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(1)}); !errors.Is(err, ingest.ErrIngestRateLimited) {
		t.Fatalf("over-budget batch: err = %v, want ErrIngestRateLimited", err)
	}

	h.now = h.now.Add(time.Minute + time.Second)

	ack, err := h.svc.Ingest(ctx, h.device, protocol.EventBatch{Events: h.batchOf(1)})
	if err != nil {
		t.Fatalf("batch after the window rolled over: %v", err)
	}
	if len(ack.Accepted) != 1 {
		t.Errorf("accepted = %v, want 1", ack.Accepted)
	}
}
