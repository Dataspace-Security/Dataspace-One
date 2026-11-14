package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// A compliance snapshot is evidence. Three database properties carry that:
// it cannot be rewritten, a second run cannot duplicate a day, and one tenant
// cannot read another's.

func snapshotFor(tenant store.Tenant, on time.Time, satisfied int) store.ComplianceSnapshot {
	return store.ComplianceSnapshot{
		TenantID: tenant.ID, TakenOn: on,
		Document:  json.RawMessage(`{"frameworks":[]}`),
		Total:     24,
		Satisfied: satisfied,
		Gaps:      24 - satisfied,
	}
}

func day(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// TestASecondSnapshotForTheSameDayIsANoOp is what makes the scheduled worker
// safe on every replica without a lease: the database refuses the duplicate,
// so two replicas racing produce one row rather than two.
func TestASecondSnapshotForTheSameDayIsANoOp(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "snap-once")
	on := day(2026, time.March, 12)

	taken, err := testDB.PutComplianceSnapshot(ctx, snapshotFor(tenant, on, 11))
	if err != nil || !taken {
		t.Fatalf("first snapshot: taken=%v err=%v", taken, err)
	}

	taken, err = testDB.PutComplianceSnapshot(ctx, snapshotFor(tenant, on, 19))
	if err != nil {
		t.Fatalf("second snapshot errored rather than being refused: %v", err)
	}
	if taken {
		t.Fatal("a second snapshot for the same day was written; two replicas would " +
			"each file one and the archive would have two answers for one date")
	}

	// And the first one stands. A later run must not be able to improve the
	// record for a day that has already been filed.
	got, err := testDB.ComplianceSnapshotOn(ctx, tenant.ID, on)
	if err != nil {
		t.Fatal(err)
	}
	if got.Satisfied != 11 {
		t.Errorf("satisfied = %d, want the originally recorded 11", got.Satisfied)
	}
}

// TestASnapshotCannotBeRewritten. Append-only is enforced by grant, not by
// convention, so a future handler cannot quietly acquire the ability. "We were
// compliant in March" is exactly the sentence somebody would want to correct.
func TestASnapshotCannotBeRewritten(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "snap-immutable")
	on := day(2026, time.March, 13)

	if _, err := testDB.PutComplianceSnapshot(ctx, snapshotFor(tenant, on, 5)); err != nil {
		t.Fatal(err)
	}

	// Straight at the app role, as a handler would. The grant is what enforces
	// this, so the test has to be the role the grant names -- going through the
	// store would only prove the store has no update method.
	conn, err := pgx.Connect(ctx, appURL)
	if err != nil {
		t.Fatalf("connect as the app role: %v", err)
	}
	defer conn.Close(ctx)

	_, updateErr := conn.Exec(ctx,
		`update compliance_snapshots set controls_satisfied = 24`)
	if updateErr == nil {
		t.Fatal("the app role updated a compliance snapshot; the archive is not append-only")
	}
	_, deleteErr := conn.Exec(ctx, `delete from compliance_snapshots`)
	if deleteErr == nil {
		t.Fatal("the app role deleted a compliance snapshot")
	}
}

// A date with no record must say so rather than returning the nearest one. An
// auditor asking for 12 March being handed the 4th's, with the difference in a
// footer, is how a report becomes wrong.
func TestAMissingDateIsNotSilentlySubstituted(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "snap-missing")

	if _, err := testDB.PutComplianceSnapshot(ctx,
		snapshotFor(tenant, day(2026, time.March, 4), 11)); err != nil {
		t.Fatal(err)
	}

	if _, err := testDB.ComplianceSnapshotOn(ctx, tenant.ID, day(2026, time.March, 12)); err == nil {
		t.Fatal("a date with no snapshot returned one anyway")
	}
}

func TestHistoryIsNewestFirstAndOmitsDocuments(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "snap-history")

	for i := 1; i <= 3; i++ {
		if _, err := testDB.PutComplianceSnapshot(ctx,
			snapshotFor(tenant, day(2026, time.March, i), i)); err != nil {
			t.Fatal(err)
		}
	}

	got, err := testDB.ComplianceHistory(ctx, tenant.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d snapshots, want 3", len(got))
	}
	if !got[0].TakenOn.After(got[1].TakenOn) {
		t.Errorf("history is not newest first: %v then %v", got[0].TakenOn, got[1].TakenOn)
	}
	// A year of history is a year of full evaluations; a trend wants the counts.
	if len(got[0].Document) != 0 {
		t.Errorf("history carries the full document (%d bytes); the trend query would "+
			"read a year of evaluations to draw a line", len(got[0].Document))
	}
}

// TestTenantsNeedingSnapshotSkipsThoseAlreadyDone keeps the common case -- a
// fleet already done for today -- to one query rather than one evaluation each.
func TestTenantsNeedingSnapshotSkipsThoseAlreadyDone(t *testing.T) {
	ctx := context.Background()
	done := newTenant(t, "snap-done")
	pending := newTenant(t, "snap-pending")
	on := day(2026, time.April, 1)

	if _, err := testDB.PutComplianceSnapshot(ctx, snapshotFor(done, on, 11)); err != nil {
		t.Fatal(err)
	}

	need, err := testDB.TenantsNeedingSnapshot(ctx, on)
	if err != nil {
		t.Fatal(err)
	}

	var sawDone, sawPending bool
	for _, id := range need {
		if id == done.ID {
			sawDone = true
		}
		if id == pending.ID {
			sawPending = true
		}
	}
	if sawDone {
		t.Error("a tenant already snapshotted for the date was returned as needing one")
	}
	if !sawPending {
		t.Error("a tenant with no snapshot for the date was not returned")
	}
}

func TestSnapshotsAreTenantIsolated(t *testing.T) {
	ctx := context.Background()
	alpha := newTenant(t, "snap-alpha")
	beta := newTenant(t, "snap-beta")
	on := day(2026, time.May, 1)

	if _, err := testDB.PutComplianceSnapshot(ctx, snapshotFor(alpha, on, 11)); err != nil {
		t.Fatal(err)
	}

	got, err := testDB.ComplianceHistory(ctx, beta.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("beta sees %d of alpha's compliance snapshots", len(got))
	}
	if _, err := testDB.ComplianceSnapshotOn(ctx, beta.ID, on); err == nil {
		t.Fatal("beta read alpha's snapshot by date")
	}
}
