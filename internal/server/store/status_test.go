package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The status page's history strip and the operator-written incidents under
// it. Both are deployment-wide tables with no tenant, so what matters here is
// the arithmetic: that a day's cell is the worst sample in it, that a day with
// no samples stays unknown, and that writing the same minute twice is a no-op.

func TestStatusHistoryTakesTheWorstSampleOfEachDay(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	component := "probe-" + uuid.NewString()

	// Three samples today: ok, degraded, ok. Yesterday: nothing. The day
	// before: one outage.
	for _, s := range []struct {
		at     time.Time
		status store.Status
	}{
		{now.Add(-2 * time.Hour), store.StatusOK},
		{now.Add(-1 * time.Hour), store.StatusDegraded},
		{now, store.StatusOK},
		{now.AddDate(0, 0, -2), store.StatusOutage},
	} {
		if err := testDB.RecordStatusSamples(ctx, s.at, []store.StatusSample{{Component: component, Status: s.status}}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	// Writing the same minute again must not duplicate it.
	if err := testDB.RecordStatusSamples(ctx, now, []store.StatusSample{{Component: component, Status: store.StatusOutage}}); err != nil {
		t.Fatalf("record again: %v", err)
	}

	histories, err := testDB.StatusHistories(ctx, now, 90)
	if err != nil {
		t.Fatalf("histories: %v", err)
	}
	h, ok := histories[component]
	if !ok {
		t.Fatalf("no history for %s", component)
	}
	if len(h.Days) != 90 {
		t.Fatalf("len(days) = %d, want 90", len(h.Days))
	}
	if got := h.Days[89]; got != store.StatusDegraded {
		t.Errorf("today = %q, want degraded (the worst of ok, degraded, ok)", got)
	}
	if got := h.Days[88]; got != "" {
		t.Errorf("yesterday = %q, want no sample", got)
	}
	if got := h.Days[87]; got != store.StatusOutage {
		t.Errorf("two days ago = %q, want outage", got)
	}
	if h.Samples != 4 || h.OKSamples != 2 {
		t.Errorf("samples = %d ok of %d, want 2 of 4 (the duplicate minute must not count)", h.OKSamples, h.Samples)
	}
}

func TestStatusSamplesArePrunedPastTheWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	component := "probe-" + uuid.NewString()

	for _, age := range []time.Duration{0, 89 * 24 * time.Hour, 91 * 24 * time.Hour} {
		if err := testDB.RecordStatusSamples(ctx, now.Add(-age), []store.StatusSample{{Component: component, Status: store.StatusOK}}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	if _, err := testDB.PruneStatusSamples(ctx, now, 90*24*time.Hour); err != nil {
		t.Fatalf("prune: %v", err)
	}
	h, err := testDB.StatusHistories(ctx, now, 90)
	if err != nil {
		t.Fatal(err)
	}
	if got := h[component].Samples; got != 2 {
		t.Errorf("samples after prune = %d, want 2 (the 91-day-old one goes, the 89-day-old one stays)", got)
	}
}

func TestStatusIncidentTimelineIsNewestFirst(t *testing.T) {
	ctx := context.Background()
	t0 := time.Now().Add(-time.Hour).Truncate(time.Second)

	inc, err := testDB.CreateStatusIncident(ctx, "Delayed event writes", "India", "investigating",
		"Elevated write latency on the event path.", t0)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := testDB.AddStatusUpdate(ctx, inc.ID, "identified", "A storage node is failing over.", t0.Add(10*time.Minute)); err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := testDB.AddStatusUpdate(ctx, inc.ID, "resolved", "Backlog drained.", t0.Add(40*time.Minute)); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	list, err := testDB.ListStatusIncidents(ctx, 50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var got *store.StatusIncident
	for i := range list {
		if list[i].ID == inc.ID {
			got = &list[i]
		}
	}
	if got == nil {
		t.Fatal("incident not listed")
	}
	if got.State != "resolved" {
		t.Errorf("state = %q, want resolved (the latest update's)", got.State)
	}
	if len(got.Updates) != 3 {
		t.Fatalf("updates = %d, want 3", len(got.Updates))
	}
	if got.Updates[0].State != "resolved" || got.Updates[2].State != "investigating" {
		t.Errorf("timeline order = %q .. %q, want resolved first, investigating last",
			got.Updates[0].State, got.Updates[2].State)
	}

	if _, err := testDB.AddStatusUpdate(ctx, uuid.New(), "monitoring", "nope", t0); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("update on an unknown incident = %v, want ErrNoRows", err)
	}
	if _, err := testDB.CreateStatusIncident(ctx, "x", "", "exploded", "", t0); err == nil {
		t.Error("an invented state was accepted")
	}
}

func TestLastSeenReleaseRoundTrips(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "status-seen")
	user, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "seen@bank.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}

	if seen, err := testDB.LastSeenRelease(ctx, tenant.ID, user.ID); err != nil || seen != "" {
		t.Fatalf("before marking: %q, %v; want empty", seen, err)
	}
	if err := testDB.SetLastSeenRelease(ctx, tenant.ID, user.ID, "2026.10.1"); err != nil {
		t.Fatal(err)
	}
	if seen, err := testDB.LastSeenRelease(ctx, tenant.ID, user.ID); err != nil || seen != "2026.10.1" {
		t.Fatalf("after marking: %q, %v; want 2026.10.1", seen, err)
	}

	// Another tenant cannot mark this user's notes read, nor read the marker.
	other := newTenant(t, "status-seen-other")
	if err := testDB.SetLastSeenRelease(ctx, other.ID, user.ID, "x"); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("cross-tenant set = %v, want ErrNoRows", err)
	}
	if _, err := testDB.LastSeenRelease(ctx, other.ID, user.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("cross-tenant get = %v, want ErrNoRows", err)
	}
}
