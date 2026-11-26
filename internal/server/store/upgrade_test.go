package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Upgrading a database that already has rows in it.
//
// Every other test here starts from an empty database and applies the whole
// migration set at once. That is not what a customer does. A customer has a
// year of events, a fleet of devices and an audit chain, and applies the
// migrations that arrived since their last release -- which is the only run
// where a NOT NULL column with no default, a check constraint existing rows
// violate, or a foreign key revalidated against real data can fail.
//
// It drives the real migration loop through the handles in export_test.go rather
// than reimplementing it, and builds its audit chain with the product's own hash
// function. Both matter: a test with its own copy of either would be checking the
// copy.

// seedAfter is the migration the fixture is written against.
//
// Deliberately one of the earliest. The fixture only inserts into tables created
// by 0001 and 0005, whose shape is fixed for ever by definition -- so every
// migration added from now on is tested against a populated database with no
// maintenance and nobody having to remember to bump a baseline at release time.
const seedAfter = "0005_events.sql"

func migrateAll(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	if err := store.Migrate(context.Background(), conn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
}

// TestEveryMigrationAppliesOnTopOfTheLast applies them one at a time.
//
// Applying the set in one go hides an ordering mistake: a migration that
// references something a *later* file creates still passes, because by the time
// anything reads the schema everything has run. Here each one has to stand on
// exactly its predecessors.
func TestEveryMigrationAppliesOnTopOfTheLast(t *testing.T) {
	s := storetest.NewScratch(t, "stepwise")
	ctx := context.Background()
	conn := s.Conn(t, "dlp_migrate")

	names, err := store.MigrationNamesForTest()
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	if len(names) < 2 {
		t.Fatalf("only %d migrations found; the embed is probably wrong", len(names))
	}

	for _, name := range names {
		if err := store.MigrateThroughForTest(ctx, conn, name); err != nil {
			t.Fatalf("applying %s on top of its predecessors: %v", name, err)
		}
	}

	applied, err := store.AppliedMigrationsForTest(ctx, conn)
	if err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	for _, name := range names {
		if !applied[name] {
			t.Errorf("%s was skipped", name)
		}
	}
}

func TestMigratingIsIdempotent(t *testing.T) {
	s := storetest.NewScratch(t, "idempotent")
	conn := s.Conn(t, "dlp_migrate")

	migrateAll(t, conn)
	// A second run is what happens when two replicas deploy together, or when an
	// operator re-runs -migrate because the first attempt's output scrolled away.
	migrateAll(t, conn)
	migrateAll(t, conn)
}

func TestAnUnknownStopPointIsAnError(t *testing.T) {
	s := storetest.NewScratch(t, "stopname")
	conn := s.Conn(t, "dlp_migrate")

	// Guards the test harness itself: a typo in seedAfter would otherwise apply
	// every migration and leave the upgrade test silently seeding a fully
	// migrated database, which is the state it exists to avoid.
	if err := store.MigrateThroughForTest(context.Background(), conn, "9999_not_a_migration.sql"); err == nil {
		t.Fatal("a stop point that does not exist was accepted")
	}
}

// --- The populated upgrade --------------------------------------------------

type seeded struct {
	tenant   uuid.UUID
	user     uuid.UUID
	device   uuid.UUID
	policy   uuid.UUID
	incident uuid.UUID
	events   int
	auditSeq int64
}

// seedAtBaseline writes rows using only the schema that exists at seedAfter.
// Raw SQL, not the Go store API: the store speaks today's schema, and the whole
// point is to write rows the way an older release did.
func seedAtBaseline(t *testing.T, conn *pgx.Conn) seeded {
	t.Helper()
	ctx := context.Background()
	s := seeded{
		tenant:   store.NewID(),
		user:     store.NewID(),
		device:   store.NewID(),
		policy:   store.NewID(),
		incident: store.NewID(),
	}

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, sql)
		}
	}

	exec(`insert into tenants (id, slug, name) values ($1, 'alpha-bank', 'Alpha Bank')`, s.tenant)
	exec(`insert into users (id, tenant_id, email, role) values ($1, $2, 'admin@alpha.example', 'admin')`,
		s.user, s.tenant)
	exec(`insert into devices (id, tenant_id, machine_id, hostname, os, mode)
	      values ($1, $2, 'LAPTOP-UPGRADE-1', 'upgrade-1.alpha.example', 'windows', 'monitor')`,
		s.device, s.tenant)
	exec(`insert into policies (id, tenant_id, name, enabled) values ($1, $2, 'Block Aadhaar to USB', true)`,
		s.policy, s.tenant)
	exec(`insert into incidents (id, tenant_id, dedupe_key, severity, first_seen, last_seen, policy_id, device_id)
	      values ($1, $2, 'upgrade-fixture', 'high', now() - interval '10 days', now() - interval '9 days', $3, $4)`,
		s.incident, s.tenant, s.policy, s.device)

	// Enough events to make a table scan cost something, and a mix of ages so the
	// retention sweep added in 0017 has both sides of its window to work with.
	const events = 500
	for i := range events {
		exec(`insert into events (id, tenant_id, event_id, device_id, incident_id, occurred_at,
		                          channel, operation, actor_user, object_path, label, matches,
		                          verdict, policy_id, policy_version, enforced, risk_score)
		      values ($1, $2, $3, $4, $5, now() - make_interval(days => $6),
		              'usb', 'write', 'samiran@alpha.example', $7, 'restricted', $8,
		              'block', $9, 1, false, 40)`,
			store.NewID(), s.tenant, fmt.Sprintf("ev-upgrade-%d", i), s.device, s.incident,
			i%30, fmt.Sprintf(`E:\export-%d.csv`, i), json.RawMessage(`{"aadhaar":{"count":3}}`),
			s.policy)
	}
	s.events = events

	// A real chain, hashed with the product's own function, so that the assertion
	// after the upgrade is about the migrations and not about a fixture that was
	// never valid.
	prev := store.GenesisHashForTest()
	for i := int64(1); i <= 5; i++ {
		e := store.AuditEntry{
			ID: store.NewID(), TenantID: s.tenant, Seq: i,
			OccurredAt: time.Now().Add(-time.Duration(i) * time.Hour).UTC().Truncate(time.Microsecond),
			ActorID:    &s.user, ActorEmail: "admin@alpha.example",
			Action: "policy.update", TargetType: "policy", TargetID: s.policy.String(),
			Detail: json.RawMessage(`{"version":1}`), PrevHash: prev,
		}
		e.RowHash = store.AuditRowHashForTest(e)
		exec(`insert into audit_log (id, tenant_id, seq, occurred_at, actor_id, actor_email,
		                             action, target_type, target_id, detail, prev_hash, row_hash)
		      values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			e.ID, e.TenantID, e.Seq, e.OccurredAt, e.ActorID, e.ActorEmail,
			e.Action, e.TargetType, e.TargetID, string(e.Detail), e.PrevHash, e.RowHash)
		prev = e.RowHash
		s.auditSeq = i
	}

	return s
}

// TestUpgradingADatabaseWithRowsInIt is the gate this file exists for.
func TestUpgradingADatabaseWithRowsInIt(t *testing.T) {
	sc := storetest.NewScratch(t, "upgrade")
	ctx := context.Background()
	conn := sc.Conn(t, "dlp_migrate")

	if err := store.MigrateThroughForTest(ctx, conn, seedAfter); err != nil {
		t.Fatalf("migrate to the baseline: %v", err)
	}
	// Seeded as the superuser: dlp_migrate is subject to FORCE ROW LEVEL SECURITY
	// like every other role, deliberately, so it cannot write tenant rows either.
	fixture := seedAtBaseline(t, sc.Conn(t, ""))

	// Everything since. On an empty database this is the path every other test
	// takes; here each statement meets rows.
	if err := store.Migrate(ctx, conn); err != nil {
		t.Fatalf("upgrading a populated database: %v", err)
	}

	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL, MaxConns: storetest.TestPoolCap()})
	if err != nil {
		t.Fatalf("open the upgraded database: %v", err)
	}
	t.Cleanup(db.Close)

	// The rows are not merely present; today's code can read them. A migration
	// that left a column null where the scanner expects a value would pass a
	// count and fail here.
	devices, err := db.ListDevices(ctx, fixture.tenant)
	if err != nil {
		t.Fatalf("list devices after upgrade: %v", err)
	}
	if len(devices) != 1 || devices[0].ID != fixture.device {
		t.Fatalf("got %d devices after the upgrade", len(devices))
	}
	if devices[0].Retired() {
		t.Error("the upgrade retired an existing device")
	}

	// Counted in SQL, because ListEvents is a paged console read and clamps its
	// limit. Reading a page as well is the part that proves today's scanner
	// copes with rows written under the old schema.
	var kept int
	if err := sc.Conn(t, "").QueryRow(ctx,
		`select count(*) from events where tenant_id = $1`, fixture.tenant).Scan(&kept); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if kept != fixture.events {
		t.Errorf("got %d events after the upgrade, seeded %d", kept, fixture.events)
	}
	events, err := db.ListEvents(ctx, fixture.tenant, store.EventFilter{Limit: 50})
	if err != nil {
		t.Fatalf("list events after upgrade: %v", err)
	}
	if len(events) != 50 {
		t.Errorf("read %d events through the current scanner, want a full page", len(events))
	}

	incidents, err := db.ListIncidents(ctx, fixture.tenant, "", 10)
	if err != nil {
		t.Fatalf("list incidents after upgrade: %v", err)
	}
	if len(incidents) != 1 {
		t.Errorf("got %d incidents after the upgrade", len(incidents))
	}

	// The audit chain is the one thing in this database that cannot be rebuilt.
	// A migration that rewrote a covered column -- even to a value that looks
	// identical -- breaks every row after it, and nothing else would notice.
	rows, err := db.VerifyAuditChain(ctx, fixture.tenant)
	if err != nil {
		t.Fatalf("the audit chain no longer verifies after the upgrade: %v", err)
	}
	if rows != fixture.auditSeq {
		t.Errorf("verified %d audit rows, seeded %d", rows, fixture.auditSeq)
	}
}

// TestTheUpgradedSchemaMatchesAFreshOne catches the other half of the problem: a
// migration whose effect on an existing database differs from its effect on an
// empty one. A column added with a default in one path and without in the other
// produces two schemas that behave the same until the day they do not.
func TestTheUpgradedSchemaMatchesAFreshOne(t *testing.T) {
	ctx := context.Background()

	upgraded := storetest.NewScratch(t, "shape_upgraded")
	uc := upgraded.Conn(t, "dlp_migrate")
	if err := store.MigrateThroughForTest(ctx, uc, seedAfter); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	seedAtBaseline(t, upgraded.Conn(t, ""))
	migrateAll(t, uc)

	fresh := storetest.NewScratch(t, "shape_fresh")
	migrateAll(t, fresh.Conn(t, "dlp_migrate"))

	a := describeSchema(t, upgraded.Conn(t, ""))
	b := describeSchema(t, fresh.Conn(t, ""))

	for key, want := range b {
		got, ok := a[key]
		if !ok {
			t.Errorf("%s exists in a fresh database and not in an upgraded one", key)
			continue
		}
		if got != want {
			t.Errorf("%s differs:\n  upgraded: %s\n  fresh:    %s", key, got, want)
		}
	}
	for key := range a {
		if _, ok := b[key]; !ok {
			t.Errorf("%s exists in an upgraded database and not in a fresh one", key)
		}
	}
}

// describeSchema renders columns, constraints and indexes as comparable strings.
func describeSchema(t *testing.T, conn *pgx.Conn) map[string]string {
	t.Helper()
	ctx := context.Background()
	out := map[string]string{}

	collect := func(kind, sql string) {
		t.Helper()
		rows, err := conn.Query(ctx, sql)
		if err != nil {
			t.Fatalf("describe %s: %v", kind, err)
		}
		defer rows.Close()
		for rows.Next() {
			var key, value string
			if err := rows.Scan(&key, &value); err != nil {
				t.Fatalf("scan %s: %v", kind, err)
			}
			out[kind+" "+key] = value
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows %s: %v", kind, err)
		}
	}

	collect("column", `
		select c.table_name || '.' || c.column_name,
		       c.data_type || ' null=' || c.is_nullable ||
		       ' default=' || coalesce(c.column_default, '-')
		from information_schema.columns c
		join information_schema.tables t
		  on t.table_schema = c.table_schema and t.table_name = c.table_name
		where c.table_schema = 'public' and t.table_type = 'BASE TABLE'
		  and c.table_name <> 'schema_migrations'`)

	collect("constraint", `
		select conrelid::regclass::text || '.' || conname, pg_get_constraintdef(oid)
		from pg_constraint
		where connamespace = 'public'::regnamespace`)

	collect("index", `
		select schemaname || '.' || indexname, indexdef
		from pg_indexes
		where schemaname = 'public' and tablename <> 'schema_migrations'`)

	collect("grant", `
		select table_name || '.' || coalesce(column_name, '*') || '.' || grantee || '.' || privilege_type,
		       'granted'
		from information_schema.column_privileges
		where table_schema = 'public' and grantee in ('dlp_app', 'dlp_system', 'dlp_migrate')`)

	collect("rls", `
		select c.relname, c.relrowsecurity::text || ' forced=' || c.relforcerowsecurity::text
		from pg_class c
		join pg_namespace n on n.oid = c.relnamespace
		where n.nspname = 'public' and c.relkind = 'r'`)

	return out
}

// --- Data migrations and row-level security ---------------------------------

// TestADataMigrationEscapesRowLevelSecurity is the guard for the defect 0021
// corrects.
//
// Migrations run as dlp_migrate, which is subject to FORCE ROW LEVEL SECURITY
// like every other role and binds no tenant, so an UPDATE or DELETE against a
// tenant-scoped table matches nothing. PostgreSQL does not consider "UPDATE 0"
// an error and the migration is recorded as applied, so the failure is invisible
// -- 0009's backfill was a no-op in every deployment for six migrations before
// anything noticed.
//
// A migration that touches data therefore has to say so, by disabling RLS for
// the table inside its own transaction. This checks that every one does.
func TestADataMigrationEscapesRowLevelSecurity(t *testing.T) {
	names, err := store.MigrationNamesForTest()
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}

	// 0009 is the defect itself, left as it was applied: an applied migration's
	// content is fixed, and editing it would change what an un-upgraded database
	// receives while doing nothing for one that has already run it. Corrected by
	// 0021_triage_backfill_redo.sql.
	known := map[string]string{
		"0009_triage.sql": "backfill was a no-op; corrected by 0021_triage_backfill_redo.sql",
	}

	for _, name := range names {
		body, err := store.MigrationBodyForTest(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		sql := strings.ToLower(stripSQLComments(string(body)))

		var touched []string
		for _, table := range tenantScopedTables {
			if regexp.MustCompile(`\bupdate\s+`+table+`\b`).MatchString(sql) ||
				regexp.MustCompile(`\bdelete\s+from\s+`+table+`\b`).MatchString(sql) {
				touched = append(touched, table)
			}
		}
		if len(touched) == 0 {
			continue
		}
		if why, ok := known[name]; ok {
			t.Logf("%s: known, %s", name, why)
			continue
		}
		if !strings.Contains(sql, "disable row level security") {
			t.Errorf("%s modifies rows in %v but never disables row level security. "+
				"It runs as dlp_migrate with no tenant bound, so every statement will "+
				"match nothing and the migration will still be recorded as applied.",
				name, touched)
		}
	}
}

// stripSQLComments removes -- comments so that a migration discussing an UPDATE
// in prose -- as 0021 does at length -- is not mistaken for one performing it.
func stripSQLComments(sql string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(sql, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

// TestTheTriageBackfillActuallyRuns exercises 0021 against the data it exists
// for: an incident resolved before 0009, where the closer's identity is sitting
// in assigned_to and resolved_by is empty.
func TestTheTriageBackfillActuallyRuns(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "backfill")
	mc := sc.Conn(t, "dlp_migrate")

	if err := store.MigrateThroughForTest(ctx, mc, "0008_rollout.sql"); err != nil {
		t.Fatalf("migrate to 0008: %v", err)
	}

	admin := sc.Conn(t, "")
	tenant, user, resolved, open := store.NewID(), store.NewID(), store.NewID(), store.NewID()
	seed := []struct {
		sql  string
		args []any
	}{
		{`insert into tenants (id, slug, name) values ($1,'alpha','Alpha')`, []any{tenant}},
		{`insert into users (id, tenant_id, email, role) values ($1,$2,'analyst@alpha.example','analyst')`,
			[]any{user, tenant}},
		{`insert into incidents (id, tenant_id, dedupe_key, status, severity, first_seen, last_seen, assigned_to)
		  values ($1,$2,'closed-in-march','resolved','high', now() - interval '180 days', now() - interval '179 days', $3)`,
			[]any{resolved, tenant, user}},
		// An open incident with an owner: the backfill must leave it alone, or
		// every live investigation loses the person working it.
		{`insert into incidents (id, tenant_id, dedupe_key, status, severity, first_seen, last_seen, assigned_to)
		  values ($1,$2,'still-open','investigating','high', now(), now(), $3)`,
			[]any{open, tenant, user}},
	}
	for _, q := range seed {
		if _, err := admin.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	migrateAll(t, mc)

	var resolvedBy, assignedTo *uuid.UUID
	var resolvedAt *time.Time
	if err := admin.QueryRow(ctx,
		`select resolved_by, assigned_to, resolved_at from incidents where id = $1`, resolved,
	).Scan(&resolvedBy, &assignedTo, &resolvedAt); err != nil {
		t.Fatalf("read the resolved incident: %v", err)
	}
	if resolvedBy == nil || *resolvedBy != user {
		t.Errorf("resolved_by = %v, want the analyst who closed it", resolvedBy)
	}
	if assignedTo != nil {
		t.Error("a resolved incident is still assigned to somebody")
	}
	if resolvedAt == nil {
		t.Error("resolved_at was not filled in")
	}

	var openAssigned *uuid.UUID
	if err := admin.QueryRow(ctx,
		`select assigned_to from incidents where id = $1`, open).Scan(&openAssigned); err != nil {
		t.Fatalf("read the open incident: %v", err)
	}
	if openAssigned == nil || *openAssigned != user {
		t.Error("the backfill unassigned an incident that is still being investigated")
	}
}
