package retention

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Partition-level retention against a database of its own: dropping a partition
// is visible to every tenant sharing the database, so these cannot run on the
// shared one.
//
// A fresh database has events_legacy covering MINVALUE up to the start of next
// month, plus three monthly partitions after it. The sweeper's clock is moved
// three months forward so that legacy lies wholly in the past and is a drop
// candidate; events are then placed relative to that clock, and the old ones
// (hundreds of days before it) all land in events_legacy.

type partFixture struct {
	env *storetest.Env
	db  *store.DB
	now time.Time
}

type partTenant struct {
	tenant store.Tenant
	device store.Device
}

func setupPartitions(t *testing.T, label string) *partFixture {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, label)
	return &partFixture{env: env, db: env.DB, now: time.Now().AddDate(0, 3, 0)}
}

func (f *partFixture) tenant(t *testing.T, name string) partTenant {
	t.Helper()
	tenant := f.env.NewTenant(t, name)
	device, err := f.db.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "M-" + name, Hostname: name + ".example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return partTenant{tenant: tenant, device: device}
}

func (f *partFixture) ingest(t *testing.T, pt partTenant, id string, at time.Time) {
	t.Helper()
	_, err := f.db.IngestEvent(context.Background(), pt.tenant.ID, store.IncomingEvent{
		EventID: id, DeviceID: pt.device.ID, OccurredAt: at,
		Channel: "usb", Operation: "write", Verdict: "log",
		Matches: json.RawMessage(`{}`),
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
}

func (f *partFixture) sweeper() *Sweeper {
	return NewSweeper(f.db, func() time.Time { return f.now }, quiet(), nil)
}

func (f *partFixture) legacyExists(t *testing.T) bool {
	t.Helper()
	var exists bool
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select to_regclass('public.events_legacy') is not null`).Scan(&exists); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	return exists
}

func (f *partFixture) has(t *testing.T, pt partTenant, id string) bool {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from events where tenant_id = $1 and event_id = $2`,
		pt.tenant.ID, id).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n > 0
}

// archived reports whether an event's row sits in events_archive (0133)
// rather than the live table.
func (f *partFixture) archived(t *testing.T, pt partTenant, id string) bool {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from events_archive where tenant_id = $1 and event_id = $2`,
		pt.tenant.ID, id).Scan(&n); err != nil {
		t.Fatalf("count archive: %v", err)
	}
	return n > 0
}

func (f *partFixture) audits(t *testing.T, tenantID uuid.UUID, action string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from audit_log where tenant_id = $1 and action = $2`,
		tenantID, action).Scan(&n); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	return n
}

func TestAPartitionOfOnlyExpiredRowsIsDroppedNotDeleted(t *testing.T) {
	f := setupPartitions(t, "ret_drop")
	a := f.tenant(t, "alpha")
	f.ingest(t, a, "ancient", f.now.Add(-500*24*time.Hour))

	f.sweeper().Pass(context.Background())

	if f.legacyExists(t) {
		t.Fatal("a partition holding only expired rows was not dropped")
	}
	if got := f.audits(t, a.tenant.ID, "retention.partition_dropped"); got != 1 {
		t.Errorf("drop wrote %d audit entries for the tenant, want 1", got)
	}
	// Dropped, not deleted row by row: the row-wise path never ran.
	if got := f.audits(t, a.tenant.ID, "retention.swept"); got != 0 {
		t.Errorf("row-wise sweep audited %d deletions, want 0", got)
	}
	if _, err := f.db.VerifyAuditChain(context.Background(), a.tenant.ID); err != nil {
		t.Errorf("audit chain no longer verifies: %v", err)
	}

	// Second pass: nothing left to drop, nothing more audited, no failure.
	f.sweeper().Pass(context.Background())
	if got := f.audits(t, a.tenant.ID, "retention.partition_dropped"); got != 1 {
		t.Errorf("a second pass audited %d drops in total, want still 1", got)
	}
}

func TestAPartitionWithALiveRowIsKeptAndExpiredRowsAreDeletedRowWise(t *testing.T) {
	f := setupPartitions(t, "ret_keep")
	a := f.tenant(t, "alpha")
	f.ingest(t, a, "ancient", f.now.Add(-500*24*time.Hour))
	f.ingest(t, a, "inside", f.now.Add(-200*24*time.Hour)) // inside the 400-day default

	f.sweeper().Pass(context.Background())

	if !f.legacyExists(t) {
		t.Fatal("a partition holding a row inside its window was dropped")
	}
	if !f.has(t, a, "inside") {
		t.Fatal("a row inside its window was lost")
	}
	if f.has(t, a, "ancient") {
		t.Error("the expired row in a kept partition was not deleted row-wise")
	}
	if got := f.audits(t, a.tenant.ID, "retention.partition_dropped"); got != 0 {
		t.Errorf("audited %d drops when nothing was dropped", got)
	}
	if got := f.audits(t, a.tenant.ID, "retention.swept"); got != 1 {
		t.Errorf("row-wise sweep audited %d times, want 1", got)
	}
}

func TestAnotherTenantsLongerWindowKeepsThePartition(t *testing.T) {
	f := setupPartitions(t, "ret_longer")
	ctx := context.Background()
	a := f.tenant(t, "alpha")
	b := f.tenant(t, "beta")
	f.ingest(t, a, "a-ancient", f.now.Add(-500*24*time.Hour))
	f.ingest(t, b, "b-ancient", f.now.Add(-500*24*time.Hour))

	if _, err := f.db.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: b.tenant.ID, EventDays: 3000, EvidenceDays: 90, IncidentDays: 3000,
	}); err != nil {
		t.Fatalf("set a long window: %v", err)
	}

	f.sweeper().Pass(ctx)

	if !f.legacyExists(t) {
		t.Fatal("the partition was dropped although beta's row is inside beta's window")
	}
	if !f.has(t, b, "b-ancient") {
		t.Error("beta's row inside its own window was deleted")
	}
	if f.has(t, a, "a-ancient") {
		t.Error("alpha's expired row survived in the kept partition")
	}
}

func TestAPlanCapCanMakeAPartitionDroppable(t *testing.T) {
	f := setupPartitions(t, "ret_cap")
	ctx := context.Background()
	a := f.tenant(t, "alpha")
	f.ingest(t, a, "ancient", f.now.Add(-500*24*time.Hour))
	if _, err := f.db.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: a.tenant.ID, EventDays: 3000, EvidenceDays: 90, IncidentDays: 3000,
	}); err != nil {
		t.Fatalf("set a long window: %v", err)
	}

	// Without the cap the 3000-day window keeps the row.
	f.sweeper().Pass(ctx)
	if !f.legacyExists(t) || !f.has(t, a, "ancient") {
		t.Fatal("a row inside its tenant's window was dropped without a plan cap")
	}

	f.sweeper().WithPlanCap(func(_ context.Context, id uuid.UUID) int {
		if id == a.tenant.ID {
			return 30
		}
		return 0
	}).Pass(ctx)
	if f.legacyExists(t) {
		t.Fatal("the plan cap did not make the partition droppable")
	}
}

func TestTheCurrentMonthIsNeverDropped(t *testing.T) {
	f := setupPartitions(t, "ret_current")
	a := f.tenant(t, "alpha")
	// The real clock: events_legacy still extends to the start of next month, so
	// it is the current partition even though its only row is long expired.
	f.now = time.Now()
	f.ingest(t, a, "old", f.now.Add(-500*24*time.Hour))

	f.sweeper().Pass(context.Background())

	if !f.legacyExists(t) {
		t.Fatal("a partition that still covers the present was dropped")
	}
	if f.has(t, a, "old") {
		t.Error("the expired row was not deleted row-wise instead")
	}
}

// A late event, from a laptop that was off the network, is dated months back, and
// with no default partition it can only be stored if its month has one. Ingest
// accepts events that old, and maintenance keeps a partition for each month, so
// the sweeper must leave an EMPTY one alone: dropping it would only have it
// recreated within the hour. (A partition holding only expired rows is still
// dropped; see TestAPartitionOfOnlyExpiredRowsIsDroppedNotDeleted.)
func TestAnEmptyPartitionInsideTheAcceptWindowIsKept(t *testing.T) {
	f := setupPartitions(t, "ret_window")
	ctx := context.Background()

	// The first monthly partition the migration made, which is empty. The
	// sweeper's clock is three months ahead of the database's, so it ended about
	// two months before the sweep: far inside the window ingest accepts events
	// for, and, were the window 31 days, long past it.
	parts, err := f.db.ListEventPartitions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, p := range parts {
		if !p.Legacy {
			name = p.Name
			break
		}
	}
	if name == "" {
		t.Fatal("the migration made no monthly partition; the test has nothing to check")
	}

	f.sweeper().Pass(ctx)

	var exists bool
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select to_regclass('public.'||$1) is not null`, name).Scan(&exists); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if !exists {
		t.Errorf("%s was dropped although it is inside the window ingest still accepts events for", name)
	}
}

// A partition holding one event of a tenant under a legal hold is not dropped,
// by the sweep or by a direct drop; released, the next pass drops it.
func TestALegalHoldArchivesTheRowsAndDropsThePartition(t *testing.T) {
	f := setupPartitions(t, "ret_hold")
	a := f.tenant(t, "alpha")
	f.ingest(t, a, "ancient", f.now.Add(-500*24*time.Hour))
	ctx := context.Background()
	if _, err := f.db.SetLegalHold(ctx, a.tenant.ID, uuid.Nil, "docket 9"); err != nil {
		t.Fatal(err)
	}

	// The hold no longer pins the partition (0133): the sweep moves the
	// held row to events_archive and drops the partition. The row stays in
	// the archive for the life of the hold.
	f.sweeper().Pass(ctx)
	if f.legacyExists(t) {
		t.Fatal("a partition holding a held tenant's event was not dropped after archiving its protected rows")
	}
	if f.has(t, a, "ancient") {
		t.Error("the archived row is still in the live events table")
	}
	if !f.archived(t, a, "ancient") {
		t.Fatal("the held row did not land in events_archive")
	}
	if got := f.audits(t, a.tenant.ID, "retention.partition_dropped"); got != 1 {
		t.Errorf("the archiving drop wrote %d audit entries, want 1", got)
	}

	// While the hold is in force, a second pass takes nothing out of the archive.
	f.sweeper().Pass(ctx)
	if !f.archived(t, a, "ancient") {
		t.Fatal("a pass under an active hold purged the archived row")
	}

	if _, err := f.db.ReleaseLegalHold(ctx, a.tenant.ID); err != nil {
		t.Fatal(err)
	}
	f.sweeper().Pass(ctx)
	if f.archived(t, a, "ancient") {
		t.Error("after the hold was released, the archived expired row was not purged")
	}
}

// An event behind an open incident keeps its partition, with no hold at all.
func TestAnOpenIncidentArchivesTheRowAndDropsThePartition(t *testing.T) {
	f := setupPartitions(t, "ret_open")
	a := f.tenant(t, "alpha")
	ctx := context.Background()
	res, err := f.db.IngestEvent(ctx, a.tenant.ID, store.IncomingEvent{
		EventID: "open-case", DeviceID: a.device.ID, OccurredAt: f.now.Add(-500 * 24 * time.Hour),
		Channel: "usb", Operation: "write", ActorUser: "samiran@bank.example",
		Verdict: "block", Matches: json.RawMessage(`{"aadhaar":{"count":3}}`), CreateIncident: true,
	}, nil)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if res.IncidentID == nil {
		t.Fatal("ingest opened no incident")
	}

	// The open case no longer pins the partition (0133): its row is archived
	// and the partition is dropped; the incident record itself is untouched.
	f.sweeper().Pass(ctx)
	if f.legacyExists(t) {
		t.Fatal("a partition holding an open case's event was not dropped after archiving the protected row")
	}
	if f.has(t, a, "open-case") {
		t.Error("the archived row is still in the live events table")
	}
	if !f.archived(t, a, "open-case") {
		t.Fatal("the open case's row did not land in events_archive")
	}

	// While the case is open, the archive keeps it.
	f.sweeper().Pass(ctx)
	if !f.archived(t, a, "open-case") {
		t.Fatal("a pass with the case still open purged the archived row")
	}

	if _, err := f.db.ResolveIncidentBySystem(ctx, a.tenant.ID, *res.IncidentID, "false_positive"); err != nil {
		t.Fatal(err)
	}
	f.sweeper().Pass(ctx)
	if f.archived(t, a, "open-case") {
		t.Error("once the incident was resolved, the archived expired row was not purged")
	}
}
