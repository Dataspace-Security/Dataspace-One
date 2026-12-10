package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Lock waits during a migration (final review 2, L-1).
//
// A migration's DDL takes a table lock -- ACCESS EXCLUSIVE for an ADD COLUMN
// or ADD CONSTRAINT ... NOT VALID, SHARE UPDATE EXCLUSIVE for a VALIDATE --
// and while it WAITS for that lock behind one long query, every later query
// on the table queues behind the waiter: a live deploy stalls ingest or the
// audit log for as long as the slowest query runs. So each migration waits
// at most migrationLockTimeout for any one lock (SET LOCAL lock_timeout in
// its transaction, a session setting around a no-transaction file), and a
// migration refused for a lock (SQLSTATE 55P03) is rolled back and tried
// again, up to migrationLockAttempts times with a growing pause, before the
// deploy fails with the lock error.
//
// It bounds the wait for a lock, not how long a lock is held once granted:
// 0227's VALIDATE scans events under SHARE UPDATE EXCLUSIVE for the whole
// scan. What that can block is partition maintenance's CREATE TABLE ...
// PARTITION OF events, and that waits at most 5 s of its own (0076/0090
// events_create_month_partition sets lock_timeout '5s') and leaves the month
// for the next hourly pass -- partitions are made months ahead -- so it never
// queues ingest behind it for longer than that.
var (
	migrationLockTimeout  = 5 * time.Second
	migrationLockAttempts = 6
	migrationLockPause    = 2 * time.Second
)

// lockNotAvailable reports whether err is a lock_timeout refusal.
func lockNotAvailable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// withLockRetry runs one migration attempt, again after a pause while it is
// refused for a lock.
func withLockRetry(ctx context.Context, attempt func() error) error {
	var err error
	for i := 0; i < migrationLockAttempts; i++ {
		if err = attempt(); err == nil || !lockNotAvailable(err) {
			return err
		}
		if i == migrationLockAttempts-1 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(migrationLockPause * time.Duration(i+1)):
		}
	}
	return err
}

func lockTimeoutSetting() string {
	return fmt.Sprintf("%dms", migrationLockTimeout.Milliseconds())
}

// Migrate applies every pending migration in filename order.
//
// conn must be the migration role (dlp_migrate), not the request-path role.
// Each migration runs in its own transaction, so a failure leaves the database
// at a known version rather than half-applied. The exception is a file marked
// no-transaction (noTransactionMarker), for CREATE INDEX CONCURRENTLY and the
// like; see applyNoTransaction.
func Migrate(ctx context.Context, conn *pgx.Conn) error {
	return migrateThrough(ctx, conn, "")
}

// migrateThrough applies migrations up to and including `last`, or all of them
// when last is empty.
//
// The stop point exists for the upgrade test, which has to build a database at
// an older schema, put rows in it, and only then apply the rest -- because a
// migration that fails on existing data passes every test that starts from an
// empty database. Unexported: staging an upgrade halfway is not an operation the
// product offers, and an exported knob for it would imply otherwise.
func migrateThrough(ctx context.Context, conn *pgx.Conn, last string) error {
	if err := requireRoles(ctx, conn); err != nil {
		return err
	}

	_, err := conn.Exec(ctx, `
		create table if not exists schema_migrations (
			name       text primary key,
			applied_at timestamptz not null default now()
		)`)
	if err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}

	names, err := migrationNames()
	if err != nil {
		return err
	}

	for _, name := range names {
		if applied[name] {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("store: read %s: %w", name, err)
		}

		if noTransaction(string(body)) {
			if err := withLockRetry(ctx, func() error {
				return applyNoTransaction(ctx, conn, name, string(body))
			}); err != nil {
				return err
			}
			if last != "" && name == last {
				return nil
			}
			continue
		}

		if err := withLockRetry(ctx, func() error {
			return applyInTransaction(ctx, conn, name, string(body))
		}); err != nil {
			return err
		}
		if last != "" && name == last {
			return nil
		}
	}
	if last != "" && !applied[last] {
		return fmt.Errorf("store: no migration named %q", last)
	}
	return nil
}

// applyInTransaction runs one migration file and records it in a single
// transaction, waiting at most migrationLockTimeout for any lock.
func applyInTransaction(ctx context.Context, conn *pgx.Conn, name, body string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin %s: %w", name, err)
	}
	if _, err := tx.Exec(ctx, `select set_config('lock_timeout', $1, true)`, lockTimeoutSetting()); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("store: lock timeout for %s: %w", name, err)
	}
	// Simple protocol: a migration file is many statements, and the extended
	// protocol pgx uses by default accepts only one per round trip.
	if _, err := tx.Conn().PgConn().Exec(ctx, body).ReadAll(); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("store: apply %s: %w", name, err)
	}
	if _, err := tx.Exec(ctx, `insert into schema_migrations (name) values ($1)`, name); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("store: record %s: %w", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit %s: %w", name, err)
	}
	return nil
}

// noTransactionMarker, as a line of its own in a migration file, makes it a
// no-transaction migration: for the statements PostgreSQL refuses inside a
// transaction block, chiefly CREATE INDEX CONCURRENTLY and DROP INDEX
// CONCURRENTLY, which a migration needs so it does not block writes to a busy
// table while an index builds.
const noTransactionMarker = "-- dssone:no-transaction"

func noTransaction(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == noTransactionMarker {
			return true
		}
	}
	return false
}

// noTransactionStatements splits a no-transaction migration into statements:
// comment lines dropped, then split on ";". Each statement must therefore be
// free of semicolons of its own (no DO blocks, function bodies or string
// literals holding one); TestNoTransactionMigrations checks that.
func noTransactionStatements(body string) []string {
	var b strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	var out []string
	for _, stmt := range strings.Split(b.String(), ";") {
		if stmt = strings.TrimSpace(stmt); stmt != "" {
			out = append(out, stmt)
		}
	}
	return out
}

// applyNoTransaction runs each statement of a no-transaction migration on its
// own, outside any transaction (a multi-statement query string is an implicit
// transaction block, so they cannot go in one round trip), and records the
// migration only after every one succeeded. A failure partway leaves it
// unrecorded, so the next run repeats the whole file: its statements must be
// safe to repeat (if [not] exists, and a drop before a concurrent build, which
// can leave an invalid index behind when it fails).
//
// The session's lock_timeout is set for the file and reset after it, so a
// CREATE INDEX CONCURRENTLY waiting on a long transaction gives up (leaving
// an invalid index the repeat drops) rather than holding its place in the
// lock queue.
func applyNoTransaction(ctx context.Context, conn *pgx.Conn, name, body string) error {
	if _, err := conn.Exec(ctx, `select set_config('lock_timeout', $1, false)`, lockTimeoutSetting()); err != nil {
		return fmt.Errorf("store: lock timeout for %s: %w", name, err)
	}
	defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), `reset lock_timeout`) }()
	for _, stmt := range noTransactionStatements(body) {
		if _, err := conn.PgConn().Exec(ctx, stmt).ReadAll(); err != nil {
			return fmt.Errorf("store: apply %s: %w", name, err)
		}
	}
	if _, err := conn.Exec(ctx, `insert into schema_migrations (name) values ($1)`, name); err != nil {
		return fmt.Errorf("store: record %s: %w", name, err)
	}
	return nil
}

// requireRoles fails early and legibly. Without these roles the grants in
// 0002_rls.sql fail with a message that sends people looking in the wrong place.
func requireRoles(ctx context.Context, conn *pgx.Conn) error {
	for _, role := range []string{"dlp_app", "dlp_system"} {
		var exists bool
		err := conn.QueryRow(ctx, `select exists (select from pg_roles where rolname = $1)`, role).Scan(&exists)
		if err != nil {
			return fmt.Errorf("store: check role %s: %w", role, err)
		}
		if !exists {
			return fmt.Errorf("store: role %q does not exist; run deploy/bootstrap.sql as a superuser first", role)
		}
	}
	return nil
}

func appliedMigrations(ctx context.Context, conn *pgx.Conn) (map[string]bool, error) {
	rows, err := conn.Query(ctx, `select name from schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	defer rows.Close()

	applied := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		applied[name] = true
	}
	return applied, rows.Err()
}

func migrationNames() ([]string, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

var (
	createTable = regexp.MustCompile(`(?i)\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?([a-z_][a-z0-9_]*)`)
	addColumn   = regexp.MustCompile(`(?i)\badd\s+column\s+(?:if\s+not\s+exists\s+)?([a-z_][a-z0-9_]*)`)
	constraint  = regexp.MustCompile(`(?i)\bconstraint\s+([a-z_][a-z0-9_]*)`)
	columnLine  = regexp.MustCompile(`(?im)^\s*([a-z][a-z0-9]*_[a-z0-9_]*)\s+(?:uuid|text|integer|int|int[248]|bigint|smallint|boolean|bool|timestamptz|timestamp|jsonb|json|bytea|date|numeric|real|double|inet|cidr|serial|bigserial|interval|char|varchar|citext|tsvector)\b`)
)

// SchemaNames lists the tables the migrations create, and the column and
// constraint names with an underscore in them, for text that must not name
// the schema (the customer-facing threat model).
func SchemaNames() map[string]bool {
	out := map[string]bool{}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return out
	}
	for _, e := range entries {
		b, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			continue
		}
		for _, re := range []*regexp.Regexp{createTable, addColumn, constraint, columnLine} {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				name := strings.ToLower(m[1])
				if re == createTable || strings.Contains(name, "_") {
					out[name] = true
				}
			}
		}
	}
	return out
}
