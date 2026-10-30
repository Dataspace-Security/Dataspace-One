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

	if got := h.metric(t, `dlp_ingest_throttled_total`); got != 1 {
		t.Errorf("dlp_ingest_throttled_total = %v, want 1", got)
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
