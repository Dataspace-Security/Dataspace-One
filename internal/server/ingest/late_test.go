package ingest_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// A laptop that was off the network for a month sends everything it saw when it
// comes back. Those incidents belong in the record, and they are in it; but each
// one used to page the tenant's owners as a fresh critical incident, one per
// hour of the month, for things that cannot be acted on any more.
func TestAnIncidentFromADeliveryThatArrivesLateIsRecordedButNotAnnounced(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.svc.WithNotifier(notify.New(h.env.DB, notify.Options{
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return h.now },
	}))
	owner, err := h.env.DB.CreateUser(ctx, store.User{TenantID: h.tenant.ID, Email: "owner@bank.example", Role: "owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	policy, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: "must wake somebody", Severity: "critical", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	for _, tc := range []struct {
		name     string
		age      time.Duration
		announce bool
	}{
		{"seen a month ago", 30 * 24 * time.Hour, false},
		{"seen just past the limit", ingest.AnnounceMaxAge + time.Hour, false},
		{"seen within the limit", ingest.AnnounceMaxAge - time.Hour, true},
	} {
		before := countCriticalNotes(t, h, owner.ID)

		ev := h.event(newEventID())
		ev.Actor.User = tc.name + "@bank.example" // its own incident
		ev.OccurredAt = h.now.Add(-tc.age)
		ev.Verdict.PolicyID = policy.ID.String()
		ack := h.ingest(t, ev)
		if len(ack.Accepted) != 1 {
			t.Fatalf("%s: accepted = %v, want the event stored", tc.name, ack.Accepted)
		}

		got := countCriticalNotes(t, h, owner.ID) - before
		if tc.announce && got != 1 {
			t.Errorf("%s: critical alerts = %d, want 1", tc.name, got)
		}
		if !tc.announce && got != 0 {
			t.Errorf("%s: critical alerts = %d, want none: it is history, not news", tc.name, got)
		}
	}

	// And the record is complete: all three incidents exist.
	incidents, err := h.env.DB.ListIncidents(ctx, h.tenant.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 3 {
		t.Errorf("incidents = %d, want 3: a late delivery must still be recorded", len(incidents))
	}
}

func countCriticalNotes(t *testing.T, h *harness, user uuid.UUID) int {
	t.Helper()
	notes, _, err := h.env.DB.ListNotifications(context.Background(), h.tenant.ID, user, false, 100)
	if err != nil {
		t.Fatalf("list notifications: %v", err)
	}
	n := 0
	for _, note := range notes {
		if strings.HasPrefix(note.Title, "Critical incident") {
			n++
		}
	}
	return n
}
