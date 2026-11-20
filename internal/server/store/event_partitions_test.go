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
	"github.com/jackc/pgx/v5"
)

// The tests here use a database of their own: they create partitions, move a
// advisory lock around and reason about which partition a row lands in, none of
// which should be visible to the tenants of the shared database.

// partitionLockKey mirrors the unexported constant in event_partitions.go.
const partitionLockKey int64 = 0x4556545041525453

// nextMonthStart is the first instant of next month in UTC, which is inside the
// first partition migration 0076 creates after events_legacy.
func nextMonthStart() time.Time {
	n := time.Now().UTC()
	return time.Date(n.Year(), n.Month()+1, 1, 0, 0, 0, 0, time.UTC)
}

func partitionName(month time.Time) string {
	return "events_p" + month.Format("200601")
}

func seedPartitionEvent(t *testing.T, env *storetest.Env, tenantID, deviceID uuid.UUID, id string, at time.Time) {
	t.Helper()
	_, err := env.DB.IngestEvent(context.Background(), tenantID, store.IncomingEvent{
		EventID: id, DeviceID: deviceID, OccurredAt: at,
		Channel: "usb", Operation: "file_copy", Verdict: "log",
		Matches: json.RawMessage(`{}`),
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
}

func partitionTenant(t *testing.T, env *storetest.Env, name string) (store.Tenant, store.Device) {
	t.Helper()
	tenant := env.NewTenant(t, name)
	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "M-" + name, Hostname: name + "-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	return tenant, device
}

func TestEnsureEventPartitionsIsIdempotent(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_idem")
	ctx := context.Background()

	// The migration already created the next three months, so a second pass has
	// nothing to do and must say so.
	n, err := env.DB.EnsureEventPartitions(ctx, 3)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if n != 0 {
		t.Errorf("created %d partitions on top of the migration's, want 0", n)
	}

	before, err := env.DB.ListEventPartitions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	// A wider window creates exactly the extra months, and repeating it creates none.
	n, err = env.DB.EnsureEventPartitions(ctx, 5)
	if err != nil {
		t.Fatalf("ensure wider: %v", err)
	}
	if n != 2 {
		t.Errorf("widening the window by two months created %d partitions", n)
	}
	n, err = env.DB.EnsureEventPartitions(ctx, 5)
	if err != nil || n != 0 {
		t.Errorf("repeat created %d partitions (err %v), want 0", n, err)
	}

	after, err := env.DB.ListEventPartitions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(after) != len(before)+2 {
		t.Errorf("have %d partitions, want %d", len(after), len(before)+2)
	}
	if !after[0].Legacy || after[0].From != nil {
		t.Errorf("first partition = %+v, want events_legacy starting at MINVALUE", after[0])
	}
	for i := 1; i < len(after); i++ {
		if after[i].Legacy || after[i].From == nil || !after[i].From.Equal(after[i-1].To) {
			t.Errorf("partition %s does not start where %s ends", after[i].Name, after[i-1].Name)
		}
	}
}

func TestEveryEventPartitionForcesRLS(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_rls")
	ctx := context.Background()
	// Including the past months made for late events: a partition holding one
	// tenant's data without row-level security would be a hole in isolation.
	if _, err := env.DB.EnsurePastEventPartitions(ctx, 14); err != nil {
		t.Fatalf("ensure past: %v", err)
	}
	conn := env.AdminConn(t)

	rows, err := conn.Query(ctx, `
		select c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       (select count(*) from pg_policy p where p.polrelid = c.oid)
		from pg_class c
		where c.oid = 'public.events'::regclass
		   or c.oid in (select inhrelid from pg_inherits where inhparent = 'public.events'::regclass)`)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var (
			name            string
			enabled, forced bool
			policies        int
		)
		if err := rows.Scan(&name, &enabled, &forced, &policies); err != nil {
			t.Fatal(err)
		}
		count++
		if !enabled || !forced || policies == 0 {
			t.Errorf("%s: enabled=%v forced=%v policies=%d, want all on", name, enabled, forced, policies)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// The parent, events_legacy, and the current month plus three. (Past months
	// covered by events_legacy add none.)
	if count < 4 {
		t.Errorf("inspected %d relations, want the parent and at least 3 partitions", count)
	}
}

func TestAnEventInNextMonthLandsInItsOwnPartition(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_land")
	ctx := context.Background()
	tenant, device := partitionTenant(t, env, "alpha")

	next := nextMonthStart()
	seedPartitionEvent(t, env, tenant.ID, device.ID, "next-month", next.Add(time.Hour))
	seedPartitionEvent(t, env, tenant.ID, device.ID, "last-year", time.Now().Add(-400*24*time.Hour))

	var got, old string
	conn := env.AdminConn(t)
	if err := conn.QueryRow(ctx,
		`select tableoid::regclass::text from events where tenant_id = $1 and event_id = 'next-month'`,
		tenant.ID).Scan(&got); err != nil {
		t.Fatalf("locate: %v", err)
	}
	if want := partitionName(next); got != want {
		t.Errorf("next month's event is in %s, want %s", got, want)
	}
	if err := conn.QueryRow(ctx,
		`select tableoid::regclass::text from events where tenant_id = $1 and event_id = 'last-year'`,
		tenant.ID).Scan(&old); err != nil {
		t.Fatalf("locate: %v", err)
	}
	if old != "events_legacy" {
		t.Errorf("an event older than the boundary is in %s, want events_legacy", old)
	}

	// The same event again is still stored once, with occurred_at in the key.
	seedPartitionEvent(t, env, tenant.ID, device.ID, "next-month", next.Add(time.Hour))
	var rowsN int
	if err := conn.QueryRow(ctx,
		`select count(*) from events where tenant_id = $1 and event_id = 'next-month'`,
		tenant.ID).Scan(&rowsN); err != nil {
		t.Fatal(err)
	}
	if rowsN != 1 {
		t.Errorf("a resent event is stored %d times, want 1", rowsN)
	}
}

func TestTenantIsolationHoldsAcrossPartitions(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_iso")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")
	b, bDev := partitionTenant(t, env, "beta")

	next := nextMonthStart().Add(time.Hour)
	old := time.Now().Add(-400 * 24 * time.Hour)
	seedPartitionEvent(t, env, a.ID, aDev.ID, "a-new", next)
	seedPartitionEvent(t, env, a.ID, aDev.ID, "a-old", old)
	seedPartitionEvent(t, env, b.ID, bDev.ID, "b-new", next)
	seedPartitionEvent(t, env, b.ID, bDev.ID, "b-old", old)

	var n int
	err := env.DB.InTenant(ctx, a.ID, func(ctx context.Context, tx pgx.Tx) error {
		// Deliberately no tenant predicate.
		return tx.QueryRow(ctx, `select count(*) from events`).Scan(&n)
	})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Errorf("tenant A sees %d events across partitions, want its own 2", n)
	}

	// Naming a partition directly is not a way around the boundary either.
	conn, err := env.DB.AppPool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()
	var direct int
	if err := conn.QueryRow(ctx, `select count(*) from `+partitionName(nextMonthStart())).Scan(&direct); err != nil {
		// No privilege on the partition is as good as no rows.
		if code := pgCode(err); code != "42501" {
			t.Fatalf("direct partition read: %v", err)
		}
		return
	}
	if direct != 0 {
		t.Errorf("an unbound session read %d rows straight from a partition", direct)
	}
}

func TestTheAppRoleCannotManagePartitions(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_priv")
	ctx := context.Background()

	for _, sql := range []string{
		`select events_drop_partition('events_legacy')`,
		`select events_ensure_partitions(1)`,
		`select events_ensure_past_partitions(1)`,
		`select events_create_month_partition('2099-01-01')`,
		`drop table events_legacy`,
		`create table events_p209901 partition of events for values from ('2099-01-01') to ('2099-02-01')`,
	} {
		if _, err := env.DB.AppPool().Exec(ctx, sql); err == nil {
			t.Errorf("dlp_app ran %q", sql)
		} else if code := pgCode(err); code != "42501" {
			t.Errorf("%q: error code = %q, want 42501: %v", sql, code, err)
		}
	}
}

// The system role may ask for the month-by-month maintenance, not for partitions
// of its own choosing: the helper they share is reachable only through them.
func TestTheSystemRoleCannotCreateAnArbitraryPartition(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_helper")
	ctx := context.Background()

	err := env.DB.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `select events_create_month_partition('2099-01-01')`)
		return err
	})
	if err == nil {
		t.Fatal("dlp_system created a partition of its own choosing")
	}
	if code := pgCode(err); code != "42501" {
		t.Errorf("error code = %q, want 42501: %v", code, err)
	}
}

// Creating a partition takes an exclusive lock on events, and waiting for it
// queues all of ingest behind the waiter. With ingest holding the table, the
// pass gives up quickly and says it made nothing, rather than hanging.
func TestMakingPastPartitionsGivesUpRatherThanBlockIngest(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_lock")
	ctx := context.Background()

	conn := env.AdminConn(t)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `lock table events in access share mode`); err != nil {
		t.Fatalf("hold events: %v", err)
	}

	start := time.Now()
	n, err := env.DB.EnsurePastEventPartitions(ctx, 2)
	if err != nil {
		t.Fatalf("ensure past while events is held: %v", err)
	}
	if n != 0 {
		t.Errorf("made %d partitions while the table was held, want none", n)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s, want it to give up within seconds of the lock timeout", took)
	}
}

func TestDroppingAnythingButAnEventsPartitionIsRefused(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_drop")
	ctx := context.Background()

	for _, name := range []string{
		"users", "events", "events_legacy; drop table users", "tenants",
	} {
		if err := env.DB.DropEventPartition(ctx, name); err == nil {
			t.Errorf("DropEventPartition(%q) succeeded", name)
		}
	}

	// Still there.
	var exists bool
	if err := env.AdminConn(t).QueryRow(ctx,
		`select to_regclass('public.users') is not null and to_regclass('public.events_legacy') is not null`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("a refused drop still removed a table")
	}

	// A real, empty partition does drop.
	next := nextMonthStart()
	name := partitionName(next.AddDate(0, 2, 0))
	if err := env.DB.DropEventPartition(ctx, name); err != nil {
		t.Fatalf("drop an empty future partition: %v", err)
	}
	// Dropping it again is success: a second replica that listed the same
	// partition must not turn the other's win into a failed pass.
	if err := env.DB.DropEventPartition(ctx, name); err != nil {
		t.Errorf("dropping an already-dropped partition = %v, want nil", err)
	}
	// A well-formed name that never existed is the same case.
	if err := env.DB.DropEventPartition(ctx, "events_p209901"); err != nil {
		t.Errorf("dropping a partition that does not exist = %v, want nil", err)
	}
}

func TestEventPartitionContents(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_contents")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")
	partitionTenant(t, env, "beta") // has no events

	next := nextMonthStart()
	seedPartitionEvent(t, env, a.ID, aDev.ID, "a", next.Add(time.Hour))

	parts, err := env.DB.ListEventPartitions(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, p := range parts {
		if p.Name != partitionName(next) {
			continue
		}
		tenants, est, err := env.DB.EventPartitionContents(ctx, p)
		if err != nil {
			t.Fatalf("contents: %v", err)
		}
		if len(tenants) != 1 || tenants[0] != a.ID {
			t.Errorf("tenants = %v, want only alpha", tenants)
		}
		if est < 0 {
			t.Errorf("estimate = %d, want a non-negative number", est)
		}
		return
	}
	t.Fatalf("no partition %s", partitionName(next))
}

func TestPartitionMaintenanceTakesTheAdvisoryLock(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_lock")
	ctx := context.Background()

	other := env.AdminConn(t)
	if _, err := other.Exec(ctx, `select pg_advisory_lock($1)`, partitionLockKey); err != nil {
		t.Fatalf("take lock: %v", err)
	}

	err := env.DB.DropEventPartition(ctx, partitionName(nextMonthStart().AddDate(0, 2, 0)))
	if !errors.Is(err, store.ErrPartitionMaintenanceBusy) {
		t.Errorf("drop while another replica holds the lock = %v, want ErrPartitionMaintenanceBusy", err)
	}
	// Ensure skips the pass rather than failing.
	if n, err := env.DB.EnsureEventPartitions(ctx, 6); err != nil || n != 0 {
		t.Errorf("ensure while locked = (%d, %v), want (0, nil)", n, err)
	}

	if _, err := other.Exec(ctx, `select pg_advisory_unlock($1)`, partitionLockKey); err != nil {
		t.Fatalf("release lock: %v", err)
	}
	if n, err := env.DB.EnsureEventPartitions(ctx, 6); err != nil || n == 0 {
		t.Errorf("ensure after release = (%d, %v), want it to create the extra months", n, err)
	}
}

func TestEventPartitionHasLiveRows(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_live")
	ctx := context.Background()
	a, aDev := partitionTenant(t, env, "alpha")
	b, bDev := partitionTenant(t, env, "beta")

	next := nextMonthStart()
	seedPartitionEvent(t, env, a.ID, aDev.ID, "a", next.Add(time.Hour))
	seedPartitionEvent(t, env, b.ID, bDev.ID, "b", next.Add(2*time.Hour))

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

	// past is before every event, so nothing has expired; future is after every
	// event, so everything has.
	past := next.Add(-24 * time.Hour)
	future := p.To.Add(24 * time.Hour)

	cases := []struct {
		name    string
		tenants []uuid.UUID
		cutoffs []time.Time
		want    bool
	}{
		{"one tenant with a long window blocks", []uuid.UUID{a.ID, b.ID}, []time.Time{past, future}, true},
		{"every tenant expired", []uuid.UUID{a.ID, b.ID}, []time.Time{future, future}, false},
		{"a tenant missing from the snapshot blocks", []uuid.UUID{a.ID}, []time.Time{future}, true},
		{"no tenants known blocks", nil, nil, true},
	}
	for _, c := range cases {
		got, err := env.DB.EventPartitionHasLiveRows(ctx, p, c.tenants, c.cutoffs)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: live = %v, want %v", c.name, got, c.want)
		}
	}

	if _, err := env.DB.EventPartitionHasLiveRows(ctx, p, []uuid.UUID{a.ID}, nil); err == nil {
		t.Error("mismatched tenants and cutoffs were accepted")
	}
}

// A laptop that was off the network sends events dated far back when it
// reconnects, and with no default partition an event in a month that has none
// fails to insert. Retention drops old empty months, and events_ensure_partitions
// only ever goes forward, so the months behind must be made on purpose.
func TestEnsurePastEventPartitionsGivesLateEventsSomewhereToLand(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_past")
	ctx := context.Background()

	if _, err := env.DB.EnsurePastEventPartitions(ctx, 14); err != nil {
		t.Fatalf("ensure past: %v", err)
	}

	parts, err := env.DB.ListEventPartitions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	covered := func(at time.Time) bool {
		for _, p := range parts {
			if (p.From == nil || !at.Before(*p.From)) && at.Before(p.To) {
				return true
			}
		}
		return false
	}
	now := time.Now().UTC()
	for back := 0; back <= 14; back++ {
		m := time.Date(now.Year(), now.Month()-time.Month(back), 1, 0, 0, 0, 0, time.UTC)
		if !covered(m) {
			t.Errorf("no partition covers %s, %d months back: an event dated then cannot be stored", m.Format("2006-01"), back)
		}
	}

	// Idempotent, and cheap: a second pass makes nothing, which is also what
	// keeps it from taking an exclusive lock on events every hour.
	if n, err := env.DB.EnsurePastEventPartitions(ctx, 14); err != nil || n != 0 {
		t.Errorf("second pass created %d partitions (err %v), want 0", n, err)
	}
}

// The reason the function exists, shown as it happens in production: retention
// has dropped the old, empty partitions (events_legacy among them), so a year-old
// event has nowhere to go and the insert fails. Once the past months are made it
// is stored, under the same row-level security as every other partition.
func TestAnEventDatedAYearAgoNeedsThePastPartitionsToExist(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "evpart_late")
	ctx := context.Background()
	tenant, device := partitionTenant(t, env, "late-bank")
	when := time.Now().UTC().AddDate(-1, 0, 0)

	// A database whose old partitions are gone, as retention leaves it.
	if err := env.DB.DropEventPartition(ctx, "events_legacy"); err != nil {
		t.Fatalf("drop events_legacy: %v", err)
	}
	_, err := env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: "too-early", DeviceID: device.ID, OccurredAt: when,
		Channel: "usb", Operation: "file_copy", Verdict: "log", Matches: json.RawMessage(`{}`),
	}, nil)
	if err == nil {
		t.Fatal("a year-old event was stored with no partition for its month; the premise of this test is wrong")
	}

	if n, err := env.DB.EnsurePastEventPartitions(ctx, 14); err != nil || n == 0 {
		t.Fatalf("ensure past created %d partitions (err %v), want some: the months behind were missing", n, err)
	}
	// seedPartitionEvent fails the test itself if the insert is refused.
	seedPartitionEvent(t, env, tenant.ID, device.ID, "late-event-1", when)
}
