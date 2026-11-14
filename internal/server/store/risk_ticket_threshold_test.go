package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Risk-score-crossing-a-threshold trigger for the SOAR-playbooks gap
// (docs/features/05-incident-response-risk.md) -- the second trigger, next
// to SLA breach, for the one action this product already takes (file a
// ticket). MarkRiskThresholdBreached is system-scoped, so its own tests
// group under one isolated env the same way TestIncidentEscalation already
// does for the identical reason: an aggregate return count against the
// shared testDB would count other tests' leftover rows.

func ingestWithRiskScore(t *testing.T, db *store.DB, tenant store.Tenant, device store.Device, dedupeKey string, riskScore int, occurredAt time.Time) uuid.UUID {
	t.Helper()
	result, err := db.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: occurredAt.Truncate(time.Microsecond),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      dedupeKey,
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return riskScore, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID
}

func TestSetRiskTicketThresholdValidatesRange(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	tooLow, tooHigh := -1, 101
	if err := testDB.SetRiskTicketThreshold(ctx, tenant.ID, &tooLow); err == nil {
		t.Error("a threshold below 0 was accepted")
	}
	if err := testDB.SetRiskTicketThreshold(ctx, tenant.ID, &tooHigh); err == nil {
		t.Error("a threshold above 100 was accepted")
	}
}

func TestRiskTicketThresholdRoundTrips(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	got, err := testDB.RiskTicketThreshold(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read default: %v", err)
	}
	if got != nil {
		t.Fatalf("default threshold = %v, want nil (not opted in)", *got)
	}

	seventy := 70
	if err := testDB.SetRiskTicketThreshold(ctx, tenant.ID, &seventy); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, err = testDB.RiskTicketThreshold(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read after set: %v", err)
	}
	if got == nil || *got != 70 {
		t.Fatalf("threshold = %v, want 70", got)
	}

	if err := testDB.SetRiskTicketThreshold(ctx, tenant.ID, nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	got, err = testDB.RiskTicketThreshold(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read after clear: %v", err)
	}
	if got != nil {
		t.Fatalf("threshold after clearing = %v, want nil", *got)
	}
}

func TestMarkRiskThresholdBreached(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "riskthreshold")
	db := env.DB

	device := func(t *testing.T, tenant store.Tenant, machineID string) store.Device {
		t.Helper()
		d, err := db.EnrollDevice(context.Background(), store.Device{
			TenantID: tenant.ID, MachineID: machineID,
			Hostname: machineID + ".bank.example", OS: "windows",
		})
		if err != nil {
			t.Fatalf("enroll device: %v", err)
		}
		return d
	}
	incidentByID := func(t *testing.T, tenant store.Tenant, id uuid.UUID) store.Incident {
		t.Helper()
		incidents, err := db.ListIncidents(context.Background(), tenant.ID, "", 0)
		if err != nil {
			t.Fatalf("list incidents: %v", err)
		}
		for _, inc := range incidents {
			if inc.ID == id {
				return inc
			}
		}
		t.Fatalf("incident %s not found", id)
		return store.Incident{}
	}

	t.Run("MarksAnIncidentAtOrAboveThreshold", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "RISK-1")
		sixty := 60
		if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &sixty); err != nil {
			t.Fatalf("set threshold: %v", err)
		}

		atThreshold := ingestWithRiskScore(t, db, tenant, dev, "risk-at-"+uuid.NewString(), 60, time.Now())
		above := ingestWithRiskScore(t, db, tenant, dev, "risk-above-"+uuid.NewString(), 90, time.Now())

		breached, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("mark: %v", err)
		}
		got := map[uuid.UUID]bool{}
		for _, b := range breached {
			got[b.ID] = true
		}
		if !got[atThreshold] {
			t.Error("an incident whose risk score exactly equals the threshold was not marked")
		}
		if !got[above] {
			t.Error("an incident above the threshold was not marked")
		}

		if inc := incidentByID(t, tenant, atThreshold); inc.RiskThresholdBreachedAt == nil {
			t.Error("risk_threshold_breached_at was not set on the store's own read-back")
		}
	})

	t.Run("DoesNotMarkBelowThreshold", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "RISK-2")
		sixty := 60
		if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &sixty); err != nil {
			t.Fatalf("set threshold: %v", err)
		}

		below := ingestWithRiskScore(t, db, tenant, dev, "risk-below-"+uuid.NewString(), 59, time.Now())

		breached, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("mark: %v", err)
		}
		for _, b := range breached {
			if b.ID == below {
				t.Fatal("an incident below the threshold was marked breached")
			}
		}
		if inc := incidentByID(t, tenant, below); inc.RiskThresholdBreachedAt != nil {
			t.Error("risk_threshold_breached_at was set on an incident below the threshold")
		}
	})

	t.Run("RequiresAThresholdToBeConfigured", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha") // no threshold set
		dev := device(t, tenant, "RISK-3")

		id := ingestWithRiskScore(t, db, tenant, dev, "risk-unconfigured-"+uuid.NewString(), 100, time.Now())

		breached, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("mark: %v", err)
		}
		for _, b := range breached {
			if b.ID == id {
				t.Fatal("a tenant with no threshold configured had an incident marked breached")
			}
		}
	})

	t.Run("IsIdempotent", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "RISK-4")
		fifty := 50
		if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &fifty); err != nil {
			t.Fatalf("set threshold: %v", err)
		}
		id := ingestWithRiskScore(t, db, tenant, dev, "risk-idempotent-"+uuid.NewString(), 80, time.Now())

		first, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("first mark: %v", err)
		}
		firstCount := 0
		for _, b := range first {
			if b.ID == id {
				firstCount++
			}
		}
		if firstCount != 1 {
			t.Fatalf("first pass touched the incident %d times, want 1", firstCount)
		}

		second, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("second mark: %v", err)
		}
		for _, b := range second {
			if b.ID == id {
				t.Fatal("second pass re-touched an already-breached incident -- not idempotent")
			}
		}
	})

	t.Run("SkipsResolvedIncidents", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "RISK-5")
		fifty := 50
		if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &fifty); err != nil {
			t.Fatalf("set threshold: %v", err)
		}
		id := ingestWithRiskScore(t, db, tenant, dev, "risk-resolved-"+uuid.NewString(), 90, time.Now())

		analyst, err := db.CreateUser(ctx, store.User{
			TenantID: tenant.ID, Email: "riskclose@alpha.example", Role: "analyst",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
			t.Fatalf("resolve: %v", err)
		}

		breached, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("mark: %v", err)
		}
		for _, b := range breached {
			if b.ID == id {
				t.Fatal("a resolved, high-risk incident was marked breached")
			}
		}
	})

	// ReopeningClearsRiskThresholdBreach: a code-review pass on the console
	// badge that surfaces this timestamp caught that correlateIncident's
	// reopen path cleared escalated_at but not risk_threshold_breached_at --
	// left stale, MarkRiskThresholdBreached's own idempotency guard
	// (`risk_threshold_breached_at is null`) would have permanently disarmed
	// the trigger for that incident id, and the console note would point at a
	// ticket attempt from a wholly separate, already-resolved episode. The
	// same reasoning the SLA test's own reopen case already applies to
	// escalated_at.
	t.Run("ReopeningClearsRiskThresholdBreach", func(t *testing.T) {
		ctx := context.Background()
		tenant := env.NewTenant(t, "alpha")
		dev := device(t, tenant, "RISK-7")
		fifty := 50
		if err := db.SetRiskTicketThreshold(ctx, tenant.ID, &fifty); err != nil {
			t.Fatalf("set threshold: %v", err)
		}
		dedupeKey := "risk-reopen-" + uuid.NewString()
		id := ingestWithRiskScore(t, db, tenant, dev, dedupeKey, 90, time.Now())

		if _, err := db.MarkRiskThresholdBreached(ctx); err != nil {
			t.Fatalf("mark: %v", err)
		}
		if inc := incidentByID(t, tenant, id); inc.RiskThresholdBreachedAt == nil {
			t.Fatal("incident was not marked breached before resolving it")
		}

		analyst, err := db.CreateUser(ctx, store.User{
			TenantID: tenant.ID, Email: "riskreopen@alpha.example", Role: "analyst",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := db.ResolveIncident(ctx, tenant.ID, id, "true_positive", analyst.ID); err != nil {
			t.Fatalf("resolve: %v", err)
		}

		reopenedID := ingestWithRiskScore(t, db, tenant, dev, dedupeKey, 90, time.Now())
		if reopenedID != id {
			t.Fatalf("reopen produced a different incident id: %s vs %s", reopenedID, id)
		}

		if inc := incidentByID(t, tenant, id); inc.RiskThresholdBreachedAt != nil {
			t.Errorf("risk_threshold_breached_at = %v, want nil -- reopening did not clear the earlier breach", *inc.RiskThresholdBreachedAt)
		}

		breached, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("mark after reopen: %v", err)
		}
		found := false
		for _, b := range breached {
			if b.ID == id {
				found = true
			}
		}
		if !found {
			t.Fatal("the still-high-risk, reopened incident was not marked breached again -- the trigger stayed permanently disarmed")
		}
	})

	// TestMarkRiskThresholdBreachedIsTenantScoped -- one tenant's own
	// threshold must never fire on a different tenant's incidents, the same
	// isolation every other system-scoped sweep in this codebase already
	// proves for itself.
	t.Run("IsTenantScoped", func(t *testing.T) {
		ctx := context.Background()
		tenantA := env.NewTenant(t, "alpha")
		tenantB := env.NewTenant(t, "beta")
		devA := device(t, tenantA, "RISK-6A")
		devB := device(t, tenantB, "RISK-6B")

		low := 10
		if err := db.SetRiskTicketThreshold(ctx, tenantA.ID, &low); err != nil {
			t.Fatalf("set threshold for A: %v", err)
		}
		// tenantB has no threshold configured.
		idA := ingestWithRiskScore(t, db, tenantA, devA, "risk-scope-a-"+uuid.NewString(), 90, time.Now())
		idB := ingestWithRiskScore(t, db, tenantB, devB, "risk-scope-b-"+uuid.NewString(), 90, time.Now())

		breached, err := db.MarkRiskThresholdBreached(ctx)
		if err != nil {
			t.Fatalf("mark: %v", err)
		}
		got := map[uuid.UUID]bool{}
		for _, b := range breached {
			got[b.ID] = true
		}
		if !got[idA] {
			t.Error("tenant A's own high-risk incident, with a threshold configured, was not marked")
		}
		if got[idB] {
			t.Error("tenant B's incident was marked breached despite no threshold configured for B")
		}
	})
}
