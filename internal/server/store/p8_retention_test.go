package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps-p8, GC10: a scoped legal hold freezes deletion and erasure for the
// people and devices it names -- and only them -- while a workspace hold
// keeps freezing everything (user decision 2026-11-26: under a hold, DSAR
// erasure keeps everything and records it).

func TestAScopedHoldKeepsOnlyTheNamedPeopleAndDevices(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	devA := enrollTestDevice(t, tenant, "SCOPE-A")
	devB := enrollTestDevice(t, tenant, "SCOPE-B")
	devC := enrollTestDevice(t, tenant, "SCOPE-C")
	const (
		alice = "alice@bank.example" // named on the hold
		bob   = "bob@bank.example"   // uses a named device
		carol = "carol@bank.example" // not covered
	)
	old := 500 * 24 * time.Hour
	holdEvent(t, tenant, devA, "alice-1", alice, old, false)
	holdEvent(t, tenant, devB, "bob-1", bob, old, false)
	holdEvent(t, tenant, devC, "carol-1", carol, old, false)

	owner := newUser(t, tenant, "owner@bank.example")
	hold, err := testDB.SetScopedLegalHold(ctx, tenant.ID, owner, "docket 9", store.LegalHoldScope{
		Scope: store.LegalHoldScoped, People: []string{"  Alice@Bank.Example "}, DeviceIDs: []uuid.UUID{devB.ID},
	})
	if err != nil {
		t.Fatalf("set scoped hold: %v", err)
	}
	if hold.Scope != store.LegalHoldScoped || len(hold.People) != 1 || hold.People[0] != alice || len(hold.DeviceIDs) != 1 {
		t.Fatalf("hold read back wrong: %+v", hold)
	}

	if n, err := testDB.ExpireEvidenceBefore(ctx, tenant.ID, time.Now().Add(-90*24*time.Hour), 100); err != nil || n != 1 {
		t.Fatalf("evidence expiry under a scoped hold touched %d rows (err %v), want 1 (carol's)", n, err)
	}
	if !hasEvidence(t, tenant, "alice-1") || !hasEvidence(t, tenant, "bob-1") || hasEvidence(t, tenant, "carol-1") {
		t.Error("evidence expiry did not keep exactly the held person's and the held device's evidence")
	}
	if n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, time.Now().Add(-400*24*time.Hour), 100); err != nil || n != 1 {
		t.Fatalf("event purge under a scoped hold deleted %d (err %v), want 1", n, err)
	}
	left := eventIDs(t, tenant)
	if !left["alice-1"] || !left["bob-1"] || left["carol-1"] {
		t.Fatalf("events left after the purge: %v, want alice-1 and bob-1", left)
	}

	// Erasure: alice is named, bob's records come from a held device --
	// both keep everything and the request records it; carol is erased.
	for _, who := range []string{alice, bob} {
		counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, who, &owner)
		if err != nil {
			t.Fatalf("erase %s: %v", who, err)
		}
		if counts.Withheld == nil || counts.Withheld.Events != 1 || counts.Withheld.HoldScope != store.LegalHoldScoped {
			t.Fatalf("erasure of %s under a scoped hold: %+v, want withheld with 1 event", who, counts)
		}
		if counts.Events != 0 {
			t.Errorf("erasure of %s changed %d events under the hold", who, counts.Events)
		}
	}
	if got := actorOf(t, tenant, "alice-1"); got != alice {
		t.Errorf("alice's event names %q after a withheld erasure", got)
	}
	if got := actorOf(t, tenant, "bob-1"); got != bob {
		t.Errorf("bob's event (held device) names %q after a withheld erasure", got)
	}

	holdEvent(t, tenant, devC, "carol-2", carol, time.Hour, false)
	counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, carol, &owner)
	if err != nil {
		t.Fatalf("erase carol: %v", err)
	}
	if counts.Withheld != nil || counts.Events != 1 {
		t.Fatalf("erasure of a person the hold does not reach: %+v, want 1 event erased", counts)
	}
	if got := actorOf(t, tenant, "carol-2"); got != store.ErasedPlaceholder {
		t.Errorf("carol's event names %q after erasure", got)
	}
}

func TestAWorkspaceHoldStillFreezesEveryone(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	dev := enrollTestDevice(t, tenant, "WS-1")
	const carol = "carol@bank.example"
	holdEvent(t, tenant, dev, "carol-1", carol, 500*24*time.Hour, false)
	owner := newUser(t, tenant, "owner@bank.example")
	hold, err := testDB.SetLegalHold(ctx, tenant.ID, owner, "regulator")
	if err != nil {
		t.Fatalf("set hold: %v", err)
	}
	if hold.Scope != store.LegalHoldWorkspace {
		t.Fatalf("default hold scope %q, want workspace", hold.Scope)
	}
	if n, err := testDB.PurgeEventsBefore(ctx, tenant.ID, time.Now().Add(-400*24*time.Hour), 100); err != nil || n != 0 {
		t.Fatalf("purge under a workspace hold deleted %d (err %v)", n, err)
	}
	counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, carol, &owner)
	if err != nil {
		t.Fatalf("erase: %v", err)
	}
	if counts.Withheld == nil || counts.Withheld.HoldScope != store.LegalHoldWorkspace {
		t.Fatalf("erasure under a workspace hold: %+v, want withheld", counts)
	}
	if got := actorOf(t, tenant, "carol-1"); got != carol {
		t.Errorf("event names %q after a withheld erasure", got)
	}
}

func TestAScopedHoldMustNameSomeone(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	owner := newUser(t, tenant, "owner@bank.example")
	if _, err := testDB.SetScopedLegalHold(ctx, tenant.ID, owner, "empty", store.LegalHoldScope{
		Scope: store.LegalHoldScoped,
	}); err == nil {
		t.Fatal("a scoped hold naming nobody was stored")
	}
}

func TestTheRequestLogForgetsAnErasedPerson(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	other := newTenant(t, "beta")
	owner := newUser(t, tenant, "owner@bank.example")
	const who = "dana@bank.example"
	if err := testDB.RecordDSARRequest(ctx, tenant.ID, who, store.DSARKindExport, store.DSAROutcomeExported, 3, &owner, "owner@bank.example"); err != nil {
		t.Fatalf("record: %v", err)
	}
	list, total, err := testDB.ListDSARRequests(ctx, tenant.ID, time.Now().Add(-time.Hour), 10)
	if err != nil || total != 1 || list[0].Subject != who || list[0].RowCount != 3 {
		t.Fatalf("log after one export: %+v total %d err %v", list, total, err)
	}
	if _, n, _ := testDB.ListDSARRequests(ctx, other.ID, time.Now().Add(-time.Hour), 10); n != 0 {
		t.Fatalf("another tenant sees %d of this tenant's requests", n)
	}
	if _, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, who, &owner); err != nil {
		t.Fatalf("erase: %v", err)
	}
	if err := testDB.RecordDSARRequest(ctx, tenant.ID, who, store.DSARKindExport, store.DSAROutcomeExported, 0, &owner, "owner@bank.example"); err != nil {
		t.Fatalf("record after erase: %v", err)
	}
	list, _, err = testDB.ListDSARRequests(ctx, tenant.ID, time.Now().Add(-time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Subject != "" || !r.Erased {
			t.Errorf("the log still names an erased person: %+v", r)
		}
	}
}

func TestNoticeVersionsCountPublishes(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	owner := newUser(t, tenant, "owner@bank.example")
	now := time.Now()
	pub := store.NoticeSettings{Published: true, ContactEmail: "dpo@bank.example", ExtraText: "one"}
	v, created, err := testDB.RecordNoticeVersionIfChanged(ctx, tenant.ID, pub, &owner, "owner@bank.example", now)
	if err != nil || !created || v.Version != 1 {
		t.Fatalf("first publish: %+v %v %v", v, created, err)
	}
	if _, created, _ := testDB.RecordNoticeVersionIfChanged(ctx, tenant.ID, pub, &owner, "owner@bank.example", now); created {
		t.Error("saving the same text again made a new version")
	}
	if _, created, _ := testDB.RecordNoticeVersionIfChanged(ctx, tenant.ID,
		store.NoticeSettings{Published: false, ExtraText: "two"}, &owner, "", now); created {
		t.Error("withdrawing the notice made a version")
	}
	pub.ExtraText = "two"
	v, created, err = testDB.RecordNoticeVersionIfChanged(ctx, tenant.ID, pub, &owner, "owner@bank.example", now)
	if err != nil || !created || v.Version != 2 {
		t.Fatalf("second publish: %+v %v %v", v, created, err)
	}
	list, err := testDB.ListNoticeVersions(ctx, tenant.ID)
	if err != nil || len(list) != 2 || list[0].Version != 2 || list[1].ExtraText != "one" {
		t.Fatalf("versions: %+v %v", list, err)
	}
}

func TestTheDeletionLogRecordsCountsPerPass(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	other := newTenant(t, "beta")
	at := time.Now().Add(-time.Hour)
	if err := testDB.RecordRetentionRun(ctx, tenant.ID, store.RetentionRun{RanAt: at}); err != nil {
		t.Fatal(err)
	}
	if err := testDB.RecordRetentionRun(ctx, tenant.ID, store.RetentionRun{RanAt: at.Add(time.Minute), Events: 4, Evidence: 2}); err != nil {
		t.Fatal(err)
	}
	runs, err := testDB.ListRetentionRuns(ctx, tenant.ID, store.RetentionRunFilter{DeletedOnly: true})
	if err != nil || len(runs) != 1 || runs[0].Events != 4 || runs[0].Deleted() != 6 {
		t.Fatalf("deleted-only runs: %+v %v", runs, err)
	}
	all, _ := testDB.ListRetentionRuns(ctx, tenant.ID, store.RetentionRunFilter{})
	if len(all) != 2 {
		t.Fatalf("all runs: %d, want 2", len(all))
	}
	if last, _ := testDB.LastRetentionRun(ctx, tenant.ID); last == nil || last.Before(at) {
		t.Fatalf("last run %v", last)
	}
	if others, _ := testDB.ListRetentionRuns(ctx, other.ID, store.RetentionRunFilter{}); len(others) != 0 {
		t.Fatalf("another tenant sees %d runs", len(others))
	}
}
