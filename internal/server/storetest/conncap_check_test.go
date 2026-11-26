package storetest

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// No database needed: pgxpool.ParseConfig is pure and NewWithConfig makes no
// eager connection, so this proves the cap lands on the pool config built from
// the same DSN shape the harness feeds it. It pins the mechanism; the exact
// number TestPoolCap() reports is whatever DLP_TEST_MAX_CONNS says, default
// included.
func TestPoolCapCheck(t *testing.T) {
	dsn := "postgres://postgres:postgres@127.0.0.1:5433/dlp?sslmode=disable"

	want := TestPoolCap()
	if want <= 0 {
		t.Fatalf("TestPoolCap() = %d, want a positive bound", want)
	}

	pcfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pcfg.MaxConns = want
	pool, err := pgxpool.NewWithConfig(context.Background(), pcfg)
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	defer pool.Close()

	if got := pool.Config().MaxConns; got != want {
		t.Errorf("pool.Config().MaxConns = %d, want %d", got, want)
	}

	// The env override must win: a large value restores the old behaviour.
	t.Setenv(TestPoolCapEnv, "7")
	if got := TestPoolCap(); got != 7 {
		t.Errorf("TestPoolCap() with %s=7 = %d, want 7", TestPoolCapEnv, got)
	}

	// A garbage value falls back to the default, never to "no cap".
	t.Setenv(TestPoolCapEnv, "not-a-number")
	if got := TestPoolCap(); got != TestPoolCapDefault {
		t.Errorf("TestPoolCap() with garbage = %d, want %d", got, TestPoolCapDefault)
	}
}
