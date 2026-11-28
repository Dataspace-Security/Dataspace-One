package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Test-only handles on the migration machinery and the audit hash.
//
// This file exists because the upgrade test needs a database of its own, which
// means importing storetest, which imports store -- so the test has to live in
// package store_test and cannot reach unexported names. Re-exporting them here
// is the usual way round that, and it keeps the alternative from happening: a
// test that reimplemented the migration loop or the row hash would be checking
// its own copy rather than the product's.

// MigrateThroughForTest applies migrations up to and including last.
func MigrateThroughForTest(ctx context.Context, conn *pgx.Conn, last string) error {
	return migrateThrough(ctx, conn, last)
}

// MigrationNamesForTest lists the embedded migrations in application order.
func MigrationNamesForTest() ([]string, error) { return migrationNames() }

// AppliedMigrationsForTest reads the ledger.
func AppliedMigrationsForTest(ctx context.Context, conn *pgx.Conn) (map[string]bool, error) {
	return appliedMigrations(ctx, conn)
}

// AuditRowHashForTest is the product's own chain hash, so a fixture chain is
// valid by construction rather than by a second implementation agreeing.
func AuditRowHashForTest(e AuditEntry) []byte { return auditRowHash(e) }

// GenesisHashForTest is the predecessor of a tenant's first audit row.
func GenesisHashForTest() []byte { return genesisHash }

// MigrationBodyForTest returns one migration's SQL, so the guard reads what will
// actually run rather than a copy on disk that may not be the embedded one.
func MigrationBodyForTest(name string) ([]byte, error) {
	return migrationFS.ReadFile("migrations/" + name)
}

// IdentitySeenSQLForTest is the directory-group count's SQL form of
// policy.IdentityMatches, so a test can check the two agree.
const IdentitySeenSQLForTest = identitySeenSQL

// ApplyMigrationForTest runs one transactional migration body the way
// migrateThrough does -- lock_timeout and the retry included -- with the
// lock wait, attempts and pause given, restoring the product's afterwards.
func ApplyMigrationForTest(ctx context.Context, conn *pgx.Conn, name, body string,
	timeout time.Duration, attempts int, pause time.Duration) error {
	t0, a0, p0 := migrationLockTimeout, migrationLockAttempts, migrationLockPause
	migrationLockTimeout, migrationLockAttempts, migrationLockPause = timeout, attempts, pause
	defer func() { migrationLockTimeout, migrationLockAttempts, migrationLockPause = t0, a0, p0 }()
	return withLockRetry(ctx, func() error { return applyInTransaction(ctx, conn, name, body) })
}
