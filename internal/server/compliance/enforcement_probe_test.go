package compliance

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The enforcement-capability probe, against a real database.
//
// The second probe with a behavioural test, and for the same reason as the
// first: it is the independent check on a claim the product makes elsewhere.
// enforcement_active reports the kill switch and used to say, on a page a
// compliance officer signs off, that "agents in enforce mode apply verdicts".
// It knew nothing of the sort. This probe is what makes that sentence checkable,
// so if it is wrong the overclaim simply returns wearing a new name.
//
// Mutation testing is why this file exists: deleting the probe's entire gap
// branch broke no test in this package.

func enforceFixture(t *testing.T) (*store.DB, store.Tenant, *enforcementCapable) {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "enforceprobe")
	return env.DB, env.NewTenant(t, "alpha-enforceprobe"), &enforcementCapable{env.DB}
}

func seedDevice(t *testing.T, db *store.DB, tenant store.Tenant, name, mode string, shim bool) {
	t.Helper()
	ctx := context.Background()
	d, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows", Mode: mode,
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, time.Now(), 1,
		store.DeviceHealth{ShimHealthy: shim}); err != nil {
		t.Fatalf("heartbeat %s: %v", name, err)
	}
}

// The finding this probe exists for. A fleet the console shows as enforcing,
// that blocks nothing.
func TestTheProbeReportsAFleetThatCannotBlock(t *testing.T) {
	db, tenant, probe := enforceFixture(t)
	seedDevice(t, db, tenant, "blocking", "enforce", true)
	seedDevice(t, db, tenant, "silent-1", "enforce", false)
	seedDevice(t, db, tenant, "silent-2", "enforce", false)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status %s, want gap: two thirds of the fleet is failing open", got.Status)
	}
	// The sentence has to say what is wrong, not that something is.
	if !strings.Contains(got.Summary, "2 of 3") {
		t.Errorf("summary does not give the numbers: %s", got.Summary)
	}
	if !strings.Contains(got.Summary, "failing open") {
		t.Errorf("summary does not say what is happening: %s", got.Summary)
	}
	if got.Detail["silent"] != 2 {
		t.Errorf("detail silent = %v, want 2", got.Detail["silent"])
	}
}

func TestTheProbeIsSatisfiedWhenEveryEnforcerHasAShim(t *testing.T) {
	db, tenant, probe := enforceFixture(t)
	seedDevice(t, db, tenant, "a", "enforce", true)
	seedDevice(t, db, tenant, "b", "enforce", true)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status %s, want satisfied: %s", got.Status, got.Summary)
	}
}

// A monitor-only fleet is manual, not a gap. It was not asked to enforce, and
// marking it as failing would put a permanent red row on the page for every
// deployment in the milestone this product currently ships -- which is how a
// compliance page teaches people to ignore it.
func TestAMonitorOnlyFleetIsManualRatherThanAGap(t *testing.T) {
	db, tenant, probe := enforceFixture(t)
	seedDevice(t, db, tenant, "watch-1", "monitor", false)
	seedDevice(t, db, tenant, "watch-2", "monitor", false)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusManual {
		t.Fatalf("status %s, want manual", got.Status)
	}
	if got.Status == StatusSatisfied {
		t.Fatal("a fleet that verified nothing was reported as satisfied")
	}
	if !strings.Contains(got.Summary, "monitor") {
		t.Errorf("summary does not explain: %s", got.Summary)
	}
}

// And the neighbouring probe must no longer claim what it cannot see. This is
// the overclaim the whole change exists to remove: enforcement_active knows the
// kill switch and nothing else.
func TestTheKillSwitchProbeNoLongerClaimsVerdictsAreApplied(t *testing.T) {
	db, tenant, _ := enforceFixture(t)
	// A fleet that cannot block anything at all.
	seedDevice(t, db, tenant, "silent", "enforce", false)

	got, err := (&enforcementActive{db}).Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("the kill switch is off, so this probe should still be satisfied: %s", got.Status)
	}
	if strings.Contains(got.Summary, "apply verdicts") {
		t.Fatalf("enforcement_active still claims endpoints apply verdicts, which it "+
			"cannot know: %s", got.Summary)
	}
	// Named the way the Compliance page names the check (COMP-4), not by its id.
	if !strings.Contains(got.Summary, "Enforcement capable") || strings.Contains(got.Summary, "enforcement_capable") {
		t.Errorf("the summary does not point, in words, at the check that does know: %s", got.Summary)
	}
}
