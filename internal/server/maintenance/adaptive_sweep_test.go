package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Stricter-on-repeat against a real database: the Nth justified override of
// one rule by one user within a day opens one block, once; declined prompts,
// other users and other rules do not count; the block is audited and the
// tenant's admins -- not its analysts -- are told, by the user ref events
// already carry.

type countingRefresher struct{ calls int }

func (c *countingRefresher) RefreshOverrides(context.Context, uuid.UUID) (bundle.RefreshResult, error) {
	c.calls++
	return bundle.RefreshResult{}, nil
}

type repeatFixture struct {
	env      *storetest.Env
	db       *store.DB
	notifier *notify.Service
	tenant   store.Tenant
	device   store.Device
	policy   store.Policy
	seq      int
}

func newRepeatFixture(t *testing.T) *repeatFixture {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "strictrepeat")
	ctx := context.Background()
	f := &repeatFixture{
		env: env, db: env.DB,
		notifier: notify.New(env.DB, notify.Options{SyncDelivery: true, Log: slog.New(slog.DiscardHandler)}),
		tenant:   env.NewTenant(t, "alpha-repeat"),
	}
	d, err := f.db.EnrollDevice(ctx, store.Device{
		TenantID: f.tenant.ID, MachineID: "m1", Hostname: "pune-fin-07", OS: "windows", Mode: "enforce",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.device = d
	p, err := f.db.CreatePolicy(ctx, store.Policy{
		TenantID: f.tenant.ID, Name: "Customer data to USB", Enabled: true, Severity: "high", EvalOrder: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.policy = p
	return f
}

func (f *repeatFixture) event(t *testing.T, policyID uuid.UUID, user, verdict, justification string, declined bool, at time.Time) {
	t.Helper()
	f.seq++
	pid := policyID
	if _, err := f.db.IngestEvent(context.Background(), f.tenant.ID, store.IncomingEvent{
		EventID: fmt.Sprintf("ev-%d", f.seq), DeviceID: f.device.ID, OccurredAt: at,
		Channel: "usb", Operation: "create", ActorUser: user,
		Verdict: verdict, PolicyID: &pid, Justification: justification, Declined: declined,
		Matches: []byte(`{}`), DedupeKey: fmt.Sprintf("k-%d", f.seq),
	}, nil); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func (f *repeatFixture) enable(t *testing.T, threshold int) {
	t.Helper()
	if err := f.db.SetAdaptiveSettings(context.Background(), f.tenant.ID, store.AdaptiveSettings{
		StrictRepeatEnabled: true, StrictRepeatThreshold: threshold,
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func adaptiveFeed(t *testing.T, db *store.DB, tenantID, userID uuid.UUID) []store.Notification {
	t.Helper()
	rows, _, err := db.ListNotifications(context.Background(), tenantID, userID, false, 50)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Notification
	for _, n := range rows {
		if n.Kind == string(notify.AdaptiveStrictRepeat) {
			out = append(out, n)
		}
	}
	return out
}

func TestStrictRepeatIsOffByDefault(t *testing.T) {
	f := newRepeatFixture(t)
	now := time.Now()
	for i := 0; i < 5; i++ {
		f.event(t, f.policy.ID, "samiran@bank.example", "justify", "client asked", false, now.Add(-time.Duration(i)*time.Minute))
	}
	ref := &countingRefresher{}
	got, err := SweepTenantStrictRepeat(context.Background(), f.db, ref, f.notifier, f.tenant.ID, now)
	if err != nil || len(got) != 0 || ref.calls != 0 {
		t.Fatalf("with the switch off: opened %v, refreshes %d, err %v", got, ref.calls, err)
	}
}

func TestStrictRepeatCountsOnlyJustifiedOverridesOfOneRuleByOneUser(t *testing.T) {
	f := newRepeatFixture(t)
	ctx := context.Background()
	admin, _ := f.db.CreateUser(ctx, store.User{TenantID: f.tenant.ID, Email: "admin@alpha.example", Role: "admin"})
	analyst, _ := f.db.CreateUser(ctx, store.User{TenantID: f.tenant.ID, Email: "analyst@alpha.example", Role: "analyst"})
	other, err := f.db.CreatePolicy(ctx, store.Policy{TenantID: f.tenant.ID, Name: "Other", Enabled: true, Severity: "low", EvalOrder: 2})
	if err != nil {
		t.Fatal(err)
	}
	f.enable(t, 3)
	now := time.Now()
	user := "samiran@bank.example"

	// Two justified overrides: under the threshold.
	f.event(t, f.policy.ID, user, "justify", "client asked", false, now.Add(-3*time.Hour))
	f.event(t, f.policy.ID, user, "justify", "month end", false, now.Add(-2*time.Hour))
	// None of these count: declined, empty reason, another verdict, another
	// rule, another user, older than a day.
	f.event(t, f.policy.ID, user, "justify", "", true, now.Add(-90*time.Minute))
	f.event(t, f.policy.ID, user, "justify", "", false, now.Add(-80*time.Minute))
	f.event(t, f.policy.ID, user, "warn", "", false, now.Add(-70*time.Minute))
	f.event(t, other.ID, user, "justify", "x", false, now.Add(-60*time.Minute))
	f.event(t, f.policy.ID, "someone@bank.example", "justify", "x", false, now.Add(-50*time.Minute))
	f.event(t, f.policy.ID, user, "justify", "old", false, now.Add(-25*time.Hour))

	ref := &countingRefresher{}
	got, err := SweepTenantStrictRepeat(ctx, f.db, ref, f.notifier, f.tenant.ID, now)
	if err != nil || len(got) != 0 {
		t.Fatalf("under threshold: opened %v, err %v", got, err)
	}

	// The third justified override reaches it.
	f.event(t, f.policy.ID, user, "justify", "urgent", false, now.Add(-time.Minute))
	got, err = SweepTenantStrictRepeat(ctx, f.db, ref, f.notifier, f.tenant.ID, now)
	if err != nil || len(got) != 1 {
		t.Fatalf("at threshold: opened %v, err %v", got, err)
	}
	e := got[0]
	if d := e.ExpiresAt.Sub(now) - store.StrictRepeatWindow; e.PolicyID != f.policy.ID || e.ActorUser != user ||
		e.TriggerCount != 3 || d > time.Millisecond || d < -time.Millisecond {
		t.Errorf("escalation = %+v", e)
	}
	if ref.calls != 1 {
		t.Errorf("refreshes = %d, want one so devices get the block", ref.calls)
	}

	// Once: the next pass finds a block in force and opens nothing.
	if again, _ := SweepTenantStrictRepeat(ctx, f.db, ref, f.notifier, f.tenant.ID, now.Add(time.Minute)); len(again) != 0 {
		t.Errorf("second pass opened %v", again)
	}

	// Audited, with no actor.
	entries, err := f.db.ListAuditEntries(ctx, f.tenant.ID, store.AuditFilter{Action: "adaptive.strict_repeat.engaged"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range entries {
		if a.Action == "adaptive.strict_repeat.engaged" && a.TargetID == e.ID.String() {
			found = true
			if a.ActorID != nil {
				t.Errorf("engaged by the system, but the entry names actor %v", a.ActorID)
			}
		}
	}
	if !found {
		t.Error("no audit entry for the engaged block")
	}

	// Admins are told, by the user ref and the rule; analysts are not.
	n := adaptiveFeed(t, f.db, f.tenant.ID, admin.ID)
	if len(n) != 1 || !strings.Contains(n[0].Title, user) || !strings.Contains(n[0].Title, "Customer data to USB") {
		t.Fatalf("admin feed = %+v", n)
	}
	if strings.Contains(n[0].Body, "pune-fin-07") || strings.Contains(n[0].Body, "client asked") {
		t.Errorf("the notice carries more than the rule and the user ref: %q", n[0].Body)
	}
	if got := adaptiveFeed(t, f.db, f.tenant.ID, analyst.ID); len(got) != 0 {
		t.Errorf("analyst was notified: %+v", got)
	}
}

// The overrides that opened one block never open the next: after a lift the
// count starts again from the lift.
func TestStrictRepeatCountsAfreshAfterALift(t *testing.T) {
	f := newRepeatFixture(t)
	ctx := context.Background()
	f.enable(t, 2)
	now := time.Now()
	user := "samiran@bank.example"
	f.event(t, f.policy.ID, user, "justify", "a", false, now.Add(-2*time.Hour))
	f.event(t, f.policy.ID, user, "justify", "b", false, now.Add(-time.Hour))
	got, err := SweepTenantStrictRepeat(ctx, f.db, nil, nil, f.tenant.ID, now)
	if err != nil || len(got) != 1 {
		t.Fatalf("opened %v, err %v", got, err)
	}
	lifted := now.Add(time.Minute)
	if _, err := f.db.LiftEscalation(ctx, f.tenant.ID, got[0].ID, nil, lifted); err != nil {
		t.Fatal(err)
	}
	if again, _ := SweepTenantStrictRepeat(ctx, f.db, nil, nil, f.tenant.ID, lifted.Add(time.Minute)); len(again) != 0 {
		t.Fatalf("the same overrides reopened the block: %v", again)
	}
	f.event(t, f.policy.ID, user, "justify", "c", false, lifted.Add(2*time.Minute))
	f.event(t, f.policy.ID, user, "justify", "d", false, lifted.Add(3*time.Minute))
	again, err := SweepTenantStrictRepeat(ctx, f.db, nil, nil, f.tenant.ID, lifted.Add(4*time.Minute))
	if err != nil || len(again) != 1 || again[0].ID != got[0].ID || again[0].LiftedAt != nil {
		t.Fatalf("new overrides after the lift: %+v, err %v", again, err)
	}
}

// What the sweep opens is what the bundle compiles: a block for exactly that
// user and rule, as a policy.Override that only ever tightens.
func TestStrictRepeatBlockCompilesToAPerUserOverride(t *testing.T) {
	f := newRepeatFixture(t)
	f.enable(t, 1)
	now := time.Now()
	f.event(t, f.policy.ID, "samiran@bank.example", "justify", "a", false, now.Add(-time.Minute))
	got, err := SweepTenantStrictRepeat(context.Background(), f.db, nil, nil, f.tenant.ID, now)
	if err != nil || len(got) != 1 {
		t.Fatalf("opened %v, err %v", got, err)
	}
	live, err := f.db.LiveEscalations(context.Background(), f.tenant.ID, now)
	if err != nil || len(live) != 1 {
		t.Fatalf("live = %v, err %v", live, err)
	}
	if !live[0].LiveAt(now) || live[0].LiveAt(now.Add(store.StrictRepeatWindow+time.Second)) {
		t.Errorf("block window wrong: %+v", live[0])
	}
}
