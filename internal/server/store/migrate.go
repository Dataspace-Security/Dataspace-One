package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migrate applies every pending migration in filename order.
//
// conn must be the migration role (dlp_migrate), not the request-path role.
// Each migration runs in its own transaction, so a failure leaves the database
// at a known version rather than half-applied.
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

		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("store: begin %s: %w", name, err)
		}
		// Simple protocol: a migration file is many statements, and the extended
		// protocol pgx uses by default accepts only one per round trip.
		if _, err := tx.Conn().PgConn().Exec(ctx, string(body)).ReadAll(); err != nil {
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
		if last != "" && name == last {
			return nil
		}
	}
	if last != "" && !applied[last] {
		return fmt.Errorf("store: no migration named %q", last)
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
