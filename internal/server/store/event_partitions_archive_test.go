package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The archiving drop (0133) against a database of its own, for the same
// reason the partition tests have one: dropping a partition and moving rows
// out of it is visible to every tenant of the shared database.

// openCaseEvent seeds one event that opens an incident, so the event is
// behind an open case and therefore protected.
func openCaseEvent(t *testing.T, env *storetest.Env, tenantID, deviceID uuid.UUID, id string, at time.Time) *uuid.UUID {
	t.Helper()
	res, err := env.DB.IngestEvent(context.Background(), tenantID, store.IncomingEvent{
		EventID: id, DeviceID: deviceID, OccurredAt: at,
		Channel: "usb", Operation: "file_copy", Verdict: "block",
		ActorUser: "samiran@bank.example", Matches: json.RawMessage(`{"aadhaar":{"count":3}}`),
		CreateIncident: true,
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
	if res.IncidentID == nil {
		t.Fatalf("ingest %s opened no incident", id)
	}
	return res.IncidentID
}

// archiveCount is how many rows the archive holds for tenantID, as the
// superuser: the application roles see the archive through RLS, but the test
// is asserting on the move itself, not on what a tenant may read.
func archiveCount(t *testing.T, env *storetest.Env, tenantID uuid.UUID) int {
	t.Helper()
	var n int
	if err := env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from events_archive where tenant_id = $1`, tenantID).Scan(&n); err != nil {
		t.Fatalf("count archive: %v", err)
	}
	return n
}

// The plain drop keeps refusing a partition that still holds protected rows:
// the archive is opt-in, and the refusal is the safety net it sits on.
func TestPlainDropStillRefusesProtectedRows(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evarch_plain")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")

	next := nextMonthStart()
	seedPartitionEvent(t, env, a.ID, aDev.ID, "held-event", next.Add(time.Hour))
	if _, err := env.DB.SetLegalHold(ctx, a.ID, uuid.Nil, "docket 1"); err != nil {
		t.Fatal(err)
	}

	if err := env.DB.DropEventPartition(ctx, partitionName(next)); !errors.Is(err, store.ErrPartitionProtected) {
		t.Fatalf("plain drop of a partition with a held event = %v, want ErrPartitionProtected", err)
	}

	// Same line for an open case, with no hold at all.
	b, bDev := partitionTenant(t, env, "beta")
	openCaseEvent(t, env, b.ID, bDev.ID, "open-case", next.Add(2*time.Hour))
	if err := env.DB.DropEventPartition(ctx, partitionName(next)); !errors.Is(err, store.ErrPartitionProtected) {
		t.Fatalf("plain drop of a partition with an open case = %v, want ErrPartitionProtected", err)
	}

	// Nothing was dropped, nothing was moved.
	var exists bool
	if err := env.AdminConn(t).QueryRow(ctx,
		`select to_regclass('public.`+partitionName(next)+`') is not null`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("a refused plain drop still removed the partition")
	}
	if n := archiveCount(t, env, a.ID) + archiveCount(t, env, b.ID); n != 0 {
		t.Errorf("the refused drops moved %d rows, want 0", n)
	}
}

// The archiving drop: a partition holding both protected rows (two tenants'
// worth, one behind an open incident, one under a hold) and an unprotected
// row of a third tenant moves exactly the protected rows out, drops the
// partition, and leaves the unprotected row behind the DROP -- in no table
// at all.
func TestTheArchivingDropMovesProtectedRowsThenDrops(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evarch_move")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")
	b, bDev := partitionTenant(t, env, "beta")
	c, cDev := partitionTenant(t, env, "gamma")

	next := nextMonthStart()
	// alpha's row is behind an open incident; beta's is under a hold. Both
	// are protected by different arms of eventIsProtected, both land in the
	// same partition, and both must move.
	incidentID := openCaseEvent(t, env, a.ID, aDev.ID, "a-open-case", next.Add(time.Hour))
	seedPartitionEvent(t, env, b.ID, bDev.ID, "b-held-event", next.Add(2*time.Hour))
	if _, err := env.DB.SetLegalHold(ctx, b.ID, uuid.Nil, "docket 2"); err != nil {
		t.Fatal(err)
	}
	// gamma's row is protected by nothing: it must leave with the partition
	// DROP, not with the archive.
	seedPartitionEvent(t, env, c.ID, cDev.ID, "c-loose-event", next.Add(3*time.Hour))

	archived, err := env.DB.DropEventPartitionArchiving(ctx, partitionName(next))
	if err != nil {
		t.Fatalf("archiving drop: %v", err)
	}
	if archived != 2 {
		t.Errorf("moved %d rows, want the 2 protected ones", archived)
	}

	// The partition is gone...
	var exists bool
	if err := env.AdminConn(t).QueryRow(ctx,
		`select to_regclass('public.`+partitionName(next)+`') is not null`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("the archiving drop did not drop the partition")
	}
	// ...and the two protected rows are in the archive. One is
	// spot-checked, incident link intact.
	var (
		eventID     string
		incidentRef uuid.UUID
	)
	if err := env.AdminConn(t).QueryRow(ctx,
		`select event_id, incident_id from events_archive where event_id = 'a-open-case'`,
	).Scan(&eventID, &incidentRef); err != nil {
		t.Fatalf("spot-check archive: %v", err)
	}
	if incidentRef != *incidentID {
		t.Errorf("archived open-case row points at incident %s, want %s", incidentRef, incidentID)
	}
	if n, want := archiveCount(t, env, a.ID), 1; n != want {
		t.Errorf("archive holds %d rows for alpha, want %d", n, want)
	}
	if n, want := archiveCount(t, env, b.ID), 1; n != want {
		t.Errorf("archive holds %d rows for beta, want %d", n, want)
	}
	// Re-run over a LATER partition (the next month, still empty and
	// unprotected): nothing moves.
	archived, err = env.DB.DropEventPartitionArchiving(ctx, partitionName(next.AddDate(0, 1, 0)))
	if err != nil {
		t.Fatalf("archiving drop of an empty later partition: %v", err)
	}
	if archived != 0 {
		t.Errorf("a partition with no protected rows moved %d, want 0", archived)
	}
	// And over the SAME (already dropped) partition name: idempotent, (0, nil).
	archived, err = env.DB.DropEventPartitionArchiving(ctx, partitionName(next))
	if err != nil {
		t.Fatalf("archiving drop of an already-dropped partition: %v", err)
	}
	if archived != 0 {
		t.Errorf("an already-dropped partition moved %d, want 0", archived)
	}
	// The archive held up: still exactly two rows across the two tenants.
	if n := archiveCount(t, env, a.ID) + archiveCount(t, env, b.ID); n != 2 {
		t.Errorf("after the re-runs the archive holds %d rows, want 2", n)
	}
	if n := archiveCount(t, env, c.ID); n != 0 {
		t.Errorf("the archive holds %d rows for gamma, want none: only protected rows go there", n)
	}
}

// A partition holding nothing protected drops as it always did, with 0
// archived, and nothing reaches the archive.
func TestTheArchivingDropMovesNothingWhenNothingIsProtected(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evarch_unprot")
	ctx := context.Background()
	b, bDev := partitionTenant(t, env, "beta")

	next := nextMonthStart()
	seedPartitionEvent(t, env, b.ID, bDev.ID, "plain-event", next.Add(time.Hour))

	archived, err := env.DB.DropEventPartitionArchiving(ctx, partitionName(next))
	if err != nil {
		t.Fatalf("archiving drop: %v", err)
	}
	if archived != 0 {
		t.Errorf("moved %d rows, want 0: nothing here is protected", archived)
	}
	var exists bool
	if err := env.AdminConn(t).QueryRow(ctx,
		`select to_regclass('public.`+partitionName(next)+`') is not null`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("an unprotected partition was not dropped")
	}
	if n := archiveCount(t, env, b.ID); n != 0 {
		t.Errorf("the archive holds %d rows, want none", n)
	}
}

// The move and the delete are one statement in one transaction (0133's
// crash-safety), so what the drop reports as moved is what the delete took
// out, and the archive count and the source count agree across the boundary:
// a crash after the commit loses nothing and moves nothing twice, a crash
// before it moves nothing at all.
func TestTheArchivingDropMovesNoMoreAndNoFewerThanItDeletes(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evarch_crash")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")

	next := nextMonthStart()
	if _, err := env.DB.SetLegalHold(ctx, a.ID, uuid.Nil, "docket 3"); err != nil {
		t.Fatal(err)
	}
	const want = 5
	for i := 0; i < want; i++ {
		seedPartitionEvent(t, env, a.ID, aDev.ID, "held-"+string(rune('a'+i)), next.Add(time.Duration(i+1)*time.Hour))
	}

	archived, err := env.DB.DropEventPartitionArchiving(ctx, partitionName(next))
	if err != nil {
		t.Fatalf("archiving drop: %v", err)
	}
	if archived != want {
		t.Fatalf("moved %d rows, want %d", archived, want)
	}
	// The move count and the delete count agree: everything moved is in the
	// archive, and nothing the move claimed is still in the source.
	if n := archiveCount(t, env, a.ID); n != want {
		t.Errorf("archive holds %d rows, want %d: a move without a delete loses a protected row on a crash", n, want)
	}
	var inSource int
	if err := env.AdminConn(t).QueryRow(ctx,
		`select count(*) from events where tenant_id = $1`, a.ID).Scan(&inSource); err != nil {
		t.Fatal(err)
	}
	if inSource != 0 {
		t.Errorf("a delete without a move left %d rows in the source behind the drop", inSource)
	}

	// A second archiving of the same rows cannot happen: the partition is
	// gone, and the archive's unique key would refuse a duplicate of an
	// (tenant_id, event_id, occurred_at) that is already there.
	var dupErr error
	if _, dupErr = env.AdminConn(t).Exec(ctx, `
		insert into events_archive
		select * from events_archive where tenant_id = $1
		limit 1`, a.ID); dupErr == nil {
		t.Error("the archive accepted a duplicate of a row it already holds")
	}
}

// EventPartitionHasUnprotectedLiveRows is the keep/drop test that makes the
// archiving drop safe: only a row the window still keeps, of a tenant the
// snapshot knows, blocks the drop -- a protected row of a known tenant no
// longer does (the archive keeps it), and an unknown tenant never stops
// blocking.
func TestTheUnprotectedLiveRowsCheck(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evarch_live")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")
	b, bDev := partitionTenant(t, env, "beta")
	g, gDev := partitionTenant(t, env, "gamma")

	next := nextMonthStart()
	// alpha is under a hold, which protects every one of its rows -- a hold
	// is tenant-wide, so alpha has no unheld row no matter what is seeded.
	if _, err := env.DB.SetLegalHold(ctx, a.ID, uuid.Nil, "docket 4"); err != nil {
		t.Fatal(err)
	}
	seedPartitionEvent(t, env, a.ID, aDev.ID, "a-held", next.Add(time.Hour))
	// beta: one open-case row (protected).
	openCaseEvent(t, env, b.ID, bDev.ID, "b-open", next.Add(3*time.Hour))
	// gamma: unheld, one plain in-window row -- the only row that can keep
	// the partition live.
	seedPartitionEvent(t, env, g.ID, gDev.ID, "g-plain", next.Add(4*time.Hour))

	parts, err := env.DB.ListEventPartitions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var p store.EventPartition
	for _, c := range parts {
		if c.Name == partitionName(next) {
			p = c
		}
	}
	if p.Name == "" {
		t.Fatalf("no partition %s in %v", partitionName(next), parts)
	}

	// past is before every seeded event, so nothing has expired; future is
	// after every one, so everything has.
	past := next.Add(-24 * time.Hour)
	future := p.To.Add(24 * time.Hour)

	cases := []struct {
		name    string
		tenants []uuid.UUID
		cutoffs []time.Time
		want    bool
	}{
		// Gamma's unheld in-window row keeps the partition; protection is
		// irrelevant next to a row no purge may take.
		{"an unheld in-window row blocks",
			[]uuid.UUID{a.ID, b.ID, g.ID}, []time.Time{past, past, past}, true},
		// The distinguishing case, with every tenant in the snapshot:
		// alpha's held and beta's open-case rows are inside their windows
		// but protected, so they no longer block (the archive has somewhere
		// to put them); gamma's row is past its window. The old
		// EventPartitionHasLiveRows still says "keep" on the two protected
		// rows; this one says "drop and archive them".
		{"protected in-window rows of known tenants no longer block",
			[]uuid.UUID{a.ID, b.ID, g.ID}, []time.Time{past, past, future}, false},
		{"expired rows, protected or not, do not block",
			[]uuid.UUID{a.ID, b.ID, g.ID}, []time.Time{future, future, future}, false},
		// Alpha is left out of the snapshot, so its held in-window row is a
		// row of an unknown tenant: it keeps the partition whatever its
		// protection, because the snapshot does not know alpha's window.
		{"a tenant missing from the snapshot blocks even when held",
			[]uuid.UUID{b.ID, g.ID}, []time.Time{future, future}, true},
		{"no tenants known blocks", nil, nil, true},
	}
	for _, c := range cases {
		got, err := env.DB.EventPartitionHasUnprotectedLiveRows(ctx, p, c.tenants, c.cutoffs)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: unprotected-live = %v, want %v", c.name, got, c.want)
		}
	}

	if _, err := env.DB.EventPartitionHasUnprotectedLiveRows(ctx, p, []uuid.UUID{a.ID}, nil); err == nil {
		t.Error("mismatched tenants and cutoffs were accepted")
	}
}
