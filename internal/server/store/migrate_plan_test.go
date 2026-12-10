package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The upgrade path's dry run (PRD 36): every pending migration is rehearsed
// in one transaction and rolled back, so the plan afterwards is unchanged;
// and a database migrated by a newer release is reported as a downgrade.
func TestMigrationPlanDryRunAndDowngrade(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "upgradeplan")
	mc := sc.Conn(t, "dlp_migrate")

	plan, err := store.PlanMigrations(ctx, mc)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Applied != 0 || len(plan.Pending) == 0 || plan.Latest != store.LatestMigration() {
		t.Fatalf("fresh database plan = applied %d pending %d latest %q", plan.Applied, len(plan.Pending), plan.Latest)
	}

	// The rehearsal needs schema_migrations to exist, as a real upgrade's does.
	if _, err := mc.Exec(ctx, `create table if not exists schema_migrations (name text primary key, applied_at timestamptz not null default now())`); err != nil {
		t.Fatal(err)
	}
	steps, err := store.DryRunMigrations(ctx, mc)
	if err != nil {
		for _, s := range steps {
			if s.Outcome == "failed" {
				t.Fatalf("dry run: %s failed: %s", s.Name, s.Error)
			}
		}
		t.Fatal(err)
	}
	ok := 0
	for _, s := range steps {
		if s.Outcome == "ok" {
			ok++
		}
	}
	if ok == 0 || len(steps) != len(plan.Pending) {
		t.Fatalf("steps = %d (%d ok), pending = %d", len(steps), ok, len(plan.Pending))
	}
	var tables int
	if err := mc.QueryRow(ctx, `select count(*) from pg_tables where schemaname = 'public' and tablename = 'tenants'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("the dry run kept its changes: tenants table count %d (%v)", tables, err)
	}

	if err := store.ApplyMigrations(ctx, mc); err != nil {
		t.Fatal(err)
	}
	after, err := store.PlanMigrations(ctx, mc)
	if err != nil || len(after.Pending) != 0 || after.LastApplied != store.LatestMigration() {
		t.Fatalf("after apply: %+v %v", after, err)
	}

	if _, err := mc.Exec(ctx, `insert into schema_migrations (name) values ('9999_from_the_future.sql')`); err != nil {
		t.Fatal(err)
	}
	future, err := store.PlanMigrations(ctx, mc)
	if err != nil || !future.Downgrade() || future.Unknown[0] != "9999_from_the_future.sql" {
		t.Fatalf("downgrade not detected: %+v %v", future, err)
	}
	if _, err := store.DryRunMigrations(ctx, mc); err == nil {
		t.Fatal("a dry run against a newer database must refuse")
	}
}
