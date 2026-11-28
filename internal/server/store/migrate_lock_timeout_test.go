package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5/pgconn"
)

// L-1 (final review 2): a migration waiting for a table lock behind one long
// query queued every later query on that table behind it. It now waits at
// most its lock_timeout, is rolled back and tried again, and fails the
// deploy with the lock error -- recording nothing -- if the lock never comes.
func TestAMigrationGivesUpWaitingForALockAndRetries(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "locktimeout")
	mc := sc.Conn(t, "dlp_migrate")
	for _, q := range []string{
		`create table if not exists schema_migrations (name text primary key, applied_at timestamptz not null default now())`,
		`create table lock_probe (a int)`,
	} {
		if _, err := mc.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	holder := sc.Conn(t, "")
	lock := func() {
		t.Helper()
		if _, err := holder.Exec(ctx, `begin; lock table lock_probe in access share mode`); err != nil {
			t.Fatal(err)
		}
	}

	// Held throughout: two short tries, then the lock error, nothing recorded.
	lock()
	start := time.Now()
	err := store.ApplyMigrationForTest(ctx, mc, "9990_probe.sql", `alter table lock_probe add column b int;`,
		150*time.Millisecond, 2, 50*time.Millisecond)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("migration under a held lock: err = %v, want lock_not_available", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("gave up after %v; the wait is not bounded", d)
	}
	var recorded bool
	if err := mc.QueryRow(ctx, `select exists (select 1 from schema_migrations where name = '9990_probe.sql')`).Scan(&recorded); err != nil || recorded {
		t.Fatalf("a refused migration was recorded (%v, %v)", recorded, err)
	}

	// Released part-way: a later try takes the lock and the migration lands.
	go func() {
		time.Sleep(400 * time.Millisecond)
		_, _ = holder.Exec(context.Background(), `rollback`)
	}()
	if err := store.ApplyMigrationForTest(ctx, mc, "9990_probe.sql", `alter table lock_probe add column b int;`,
		150*time.Millisecond, 10, 100*time.Millisecond); err != nil {
		t.Fatalf("migration after the lock was released: %v", err)
	}
	if err := mc.QueryRow(ctx, `select exists (select 1 from schema_migrations where name = '9990_probe.sql')`).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("the migration was not recorded (%v, %v)", recorded, err)
	}
}
