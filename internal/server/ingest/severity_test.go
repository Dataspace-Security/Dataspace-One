package ingest_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The policy editor asks for a severity -- low, medium, high, critical -- and
// it used to go nowhere: an incident's severity was derived from the verdict
// alone, so every block was "high", and the critical-incident alert followed
// the risk score alone. An administrator who marked "card numbers to an AI
// tool" critical got no alert when a full card, expiry and CVV were blocked
// at risk 71. The incident now takes the severity its policy was given, and a
// critical one raises the critical alert whatever its score.
func TestAnIncidentTakesTheSeverityItsPolicyWasGiven(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.svc.WithNotifier(notify.New(h.env.DB, notify.Options{
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return h.now },
	}))
	owner, err := h.env.DB.CreateUser(ctx, store.User{TenantID: h.tenant.ID, Email: "owner@bank.example", Role: "owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}

	for _, tc := range []struct {
		policySeverity, want string
	}{
		{"critical", "critical"},
		{"low", "low"},
	} {
		p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
			TenantID: h.tenant.ID, Name: "rule " + tc.policySeverity, Severity: tc.policySeverity, Enabled: true,
		})
		if err != nil {
			t.Fatalf("create policy: %v", err)
		}
		ev := h.event(newEventID())
		ev.Actor.User = tc.policySeverity + "@bank.example" // its own incident
		ev.Verdict.PolicyID = p.ID.String()
		h.ingest(t, ev)

		incidents, err := h.env.DB.ListIncidents(ctx, h.tenant.ID, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		for _, inc := range incidents {
			if inc.PolicyID != nil && *inc.PolicyID == p.ID {
				got = inc.Severity
			}
		}
		if got != tc.want {
			t.Errorf("policy severity %s: incident severity = %q, want %q", tc.policySeverity, got, tc.want)
		}
	}

	notes, _, err := h.env.DB.ListNotifications(ctx, h.tenant.ID, owner.ID, false, 50)
	if err != nil {
		t.Fatalf("list notifications: %v", err)
	}
	var critical int
	for _, n := range notes {
		if strings.HasPrefix(n.Title, "Critical incident") {
			critical++
		}
	}
	if critical != 1 {
		t.Errorf("critical-incident alerts = %d, want 1: the critical policy's incident must raise one, the low one must not", critical)
	}
}
