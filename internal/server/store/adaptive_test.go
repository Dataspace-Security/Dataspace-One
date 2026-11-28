package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

func TestAdaptiveSettingsDefaultOffAndBounded(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "adaptive-settings")
	s, err := testDB.AdaptiveSettings(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.WatchlistEnabled || s.StrictRepeatEnabled || s.StrictRepeatThreshold != store.DefaultStrictRepeatThreshold || s.UpdatedAt != nil {
		t.Errorf("defaults = %+v", s)
	}
	for _, bad := range []int{0, store.MaxStrictRepeatThreshold + 1} {
		if err := testDB.SetAdaptiveSettings(ctx, tenant.ID, store.AdaptiveSettings{StrictRepeatThreshold: bad}, nil, time.Now()); !errors.Is(err, store.ErrThresholdRange) {
			t.Errorf("threshold %d: %v", bad, err)
		}
	}
}

// One tenant's watches, blocks and justified overrides are invisible to and
// untouchable by another.
func TestAdaptiveRowsAreTenantScoped(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "adaptive-a")
	b := newTenant(t, "adaptive-b")
	now := time.Now()

	group, err := testDB.CreateDeviceGroup(ctx, a.ID, "watched")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := testDB.CreatePolicy(ctx, store.Policy{TenantID: a.ID, Name: "p", Enabled: true, Severity: "high", EvalOrder: 1})
	if err != nil {
		t.Fatal(err)
	}
	w, err := testDB.CreateWatch(ctx, a.ID, store.Watch{
		DeviceGroupID: group.ID, Rules: []store.WatchRule{{PolicyID: pol.ID, Verdict: "block"}},
		Until: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.GroupName != "watched" || len(w.Rules) != 1 {
		t.Errorf("watch = %+v", w)
	}

	// A group belonging to another tenant cannot be watched.
	if _, err := testDB.CreateWatch(ctx, b.ID, store.Watch{
		DeviceGroupID: group.ID, Rules: []store.WatchRule{}, Until: now.Add(time.Hour),
	}); err == nil {
		t.Error("tenant B watched tenant A's group")
	}

	e, opened, err := testDB.OpenEscalation(ctx, a.ID, store.RepeatCandidate{PolicyID: pol.ID, ActorUser: "u@a", Count: 3}, now)
	if err != nil || !opened {
		t.Fatalf("open: %v %v", opened, err)
	}
	// A second open while the block is in force does nothing.
	if _, again, err := testDB.OpenEscalation(ctx, a.ID, store.RepeatCandidate{PolicyID: pol.ID, ActorUser: "u@a", Count: 4}, now.Add(time.Minute)); err != nil || again {
		t.Errorf("reopen while live: %v %v", again, err)
	}

	if ws, _ := testDB.ListWatches(ctx, b.ID, now); len(ws) != 0 {
		t.Errorf("tenant B lists %d watches", len(ws))
	}
	if es, _ := testDB.ListEscalations(ctx, b.ID, now); len(es) != 0 {
		t.Errorf("tenant B lists %d blocks", len(es))
	}
	if _, err := testDB.RevokeWatch(ctx, b.ID, w.ID, nil, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("tenant B revoke: %v, want no rows", err)
	}
	if _, err := testDB.LiftEscalation(ctx, b.ID, e.ID, nil, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("tenant B lift: %v, want no rows", err)
	}

	// Tenant B's justified overrides never count towards tenant A's, and the
	// other way round.
	d, err := testDB.EnrollDevice(ctx, store.Device{TenantID: b.ID, MachineID: "b1", Hostname: "b1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		pid := pol.ID // tenant A's policy id, reported by a tenant B device
		if _, err := testDB.IngestEvent(ctx, b.ID, store.IncomingEvent{
			EventID: fmt.Sprintf("b-%d", i), DeviceID: d.ID, OccurredAt: now.Add(-time.Duration(i+1) * time.Minute),
			Channel: "usb", Operation: "create", ActorUser: "u@b", Verdict: "justify", PolicyID: &pid,
			Justification: "why", Matches: []byte(`{}`), DedupeKey: fmt.Sprintf("b-%d", i),
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := testDB.RepeatCandidates(ctx, a.ID, 1, now); err != nil || len(got) != 0 {
		t.Errorf("tenant A candidates = %v, %v", got, err)
	}
	if got, err := testDB.RepeatCandidates(ctx, b.ID, 3, now); err != nil || len(got) != 1 || got[0].ActorUser != "u@b" {
		t.Errorf("tenant B candidates = %v, %v", got, err)
	}

	// Revoke and lift end things once.
	if _, err := testDB.RevokeWatch(ctx, a.ID, w.ID, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.RevokeWatch(ctx, a.ID, w.ID, nil, now); !errors.Is(err, store.ErrWatchEnded) {
		t.Errorf("second revoke: %v", err)
	}
	if live, _ := testDB.LiveWatches(ctx, a.ID, now); len(live) != 0 {
		t.Errorf("revoked watch still live: %v", live)
	}
	if _, err := testDB.LiftEscalation(ctx, a.ID, e.ID, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.LiftEscalation(ctx, a.ID, e.ID, nil, now); !errors.Is(err, store.ErrEscalationEnded) {
		t.Errorf("second lift: %v", err)
	}
	if live, _ := testDB.LiveEscalations(ctx, a.ID, now); len(live) != 0 {
		t.Errorf("lifted block still live: %v", live)
	}
	// Pruned once long ended.
	if n, err := testDB.PruneEscalations(ctx, a.ID, now.Add(time.Hour)); err != nil || n != 1 {
		t.Errorf("prune = %d, %v", n, err)
	}
}

// TestRepeatCandidatesDoNotCountPlaceholderActors: an erased person's events
// all read "[erased]" for actor_user, and a tenant whose pseudonym key cannot
// be resolved shows "User (hidden)". Neither is a person overriding a policy;
// a threshold of them must not open a block against a label that names no
// one, or a block on a person the tenant asked to be forgotten.
func TestRepeatCandidatesDoNotCountPlaceholderActors(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "adaptive-placeholders")
	now := time.Now()

	pol, err := testDB.CreatePolicy(ctx, store.Policy{TenantID: tenant.ID, Name: "p", Enabled: true, Severity: "high", EvalOrder: 1})
	if err != nil {
		t.Fatal(err)
	}
	d, err := testDB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "ph1", Hostname: "ph1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}

	// Justified overrides that would meet a threshold of 3 in the window,
	// under each placeholder actor. A real actor on the same policy must not
	// be affected: it is excluded only when it is a placeholder.
	actors := map[string]string{
		"real":   "real-actor",
		"erased": store.ErasedPlaceholder,
		"hidden": "User (hidden)",
	}
	overrides := map[string]int{"real": 3, "erased": 3, "hidden": 3}
	for i := 0; i < 3; i++ {
		for who, ref := range actors {
			if _, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
				EventID: fmt.Sprintf("%s-%d", who, i), DeviceID: d.ID, OccurredAt: now.Add(-time.Duration(i+1) * time.Minute),
				Channel: "usb", Operation: "create", ActorUser: ref, Verdict: "justify", PolicyID: &pol.ID,
				Justification: "why", Matches: []byte(`{}`), DedupeKey: fmt.Sprintf("ph-%s-%d", who, i),
			}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Threshold 3: the real actor alone qualifies, the placeholders must not.
	got, err := testDB.RepeatCandidates(ctx, tenant.ID, 3, now)
	if err != nil {
		t.Fatalf("repeat candidates: %v", err)
	}
	byActor := map[string]int{}
	for _, c := range got {
		byActor[c.ActorUser] = c.Count
	}
	if n := byActor[actors["real"]]; n != overrides["real"] {
		t.Errorf("the real actor's overrides did not count: candidates = %v", got)
	}
	if _, ok := byActor[store.ErasedPlaceholder]; ok {
		t.Errorf("%s overrides counted: %d of them reached a threshold and would open a block naming nobody",
			store.ErasedPlaceholder, byActor[store.ErasedPlaceholder])
	}
	if _, ok := byActor["User (hidden)"]; ok {
		t.Errorf("%d hidden-placeholder overrides counted: it is not a person, and a block on it re-blocks whoever it stands for",
			byActor["User (hidden)"])
	}
}
