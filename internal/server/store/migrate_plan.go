package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The upgrade path's view of migrations (PRD 36): what an upgrade to this
// binary would apply, whether the database is already ahead of it, and a
// dry run that applies the pending migrations inside a transaction and rolls
// it back. Used by `dssonectl upgrade plan|apply` and by the support bundle.

// MigrationPlan compares a database's applied migrations with the ones this
// binary carries.
type MigrationPlan struct {
	// Applied is how many of this binary's migrations the database has.
	Applied int `json:"applied"`
	// LastApplied is the newest applied migration name.
	LastApplied string `json:"last_applied"`
	// Latest is the newest migration this binary carries.
	Latest string `json:"latest"`
	// Pending are this binary's migrations the database does not have, in
	// the order they would run.
	Pending []string `json:"pending"`
	// Unknown are migrations the database has and this binary does not: the
	// database was migrated by a newer release. Running an older binary
	// against it is a downgrade, which is never done by migration -- it is
	// done by restoring the backup taken before the upgrade.
	Unknown []string `json:"unknown"`
	// NoTransaction are the pending migrations a dry run cannot rehearse
	// (CREATE INDEX CONCURRENTLY and the like).
	NoTransaction []string `json:"no_transaction"`
}

// Downgrade reports whether the database is ahead of this binary.
func (p MigrationPlan) Downgrade() bool { return len(p.Unknown) > 0 }

// LatestMigration is the newest migration this binary carries.
func LatestMigration() string {
	names, err := migrationNames()
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[len(names)-1]
}

// PlanMigrations reads schema_migrations on conn and compares. A database
// with no schema_migrations table is a fresh one: everything is pending.
func PlanMigrations(ctx context.Context, conn *pgx.Conn) (MigrationPlan, error) {
	names, err := migrationNames()
	if err != nil {
		return MigrationPlan{}, err
	}
	var exists bool
	if err := conn.QueryRow(ctx, `select to_regclass('public.schema_migrations') is not null`).Scan(&exists); err != nil {
		return MigrationPlan{}, err
	}
	applied := map[string]bool{}
	if exists {
		if applied, err = appliedMigrations(ctx, conn); err != nil {
			return MigrationPlan{}, err
		}
	}
	return planFrom(names, applied), nil
}

func planFrom(names []string, applied map[string]bool) MigrationPlan {
	p := MigrationPlan{Pending: []string{}, Unknown: []string{}, NoTransaction: []string{}}
	if len(names) > 0 {
		p.Latest = names[len(names)-1]
	}
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
		if applied[n] {
			p.Applied++
			p.LastApplied = n
			continue
		}
		p.Pending = append(p.Pending, n)
		if body, err := migrationFS.ReadFile("migrations/" + n); err == nil && noTransaction(string(body)) {
			p.NoTransaction = append(p.NoTransaction, n)
		}
	}
	for n := range applied {
		if !known[n] {
			p.Unknown = append(p.Unknown, n)
			if n > p.LastApplied {
				p.LastApplied = n
			}
		}
	}
	sortStrings(p.Unknown)
	return p
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for k := i; k > 0 && s[k] < s[k-1]; k-- {
			s[k], s[k-1] = s[k-1], s[k]
		}
	}
}

// DryRunStep is one pending migration's rehearsal.
type DryRunStep struct {
	Name     string        `json:"name"`
	Outcome  string        `json:"outcome"` // ok | failed | skipped | not_reached
	Error    string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ns"`
}

// ErrDryRunFailed is a dry run in which a pending migration failed.
var ErrDryRunFailed = errors.New("store: a pending migration failed its dry run")

// DryRunMigrations applies every pending migration inside one transaction,
// each under a savepoint, and rolls the whole transaction back. Nothing is
// kept. A failure stops the run: the migrations after it may depend on it.
//
// It takes the same locks the real upgrade would, for as long as the
// migrations run, with a 5 s lock timeout so it gives up rather than queue
// behind live traffic. Run it in a maintenance window, or -- better --
// against a copy restored from last night's backup.
//
// A no-transaction migration (CREATE INDEX CONCURRENTLY) cannot run inside
// the rehearsal and is reported as skipped; it is the kind of statement that
// fails for want of time, not for want of correctness.
func DryRunMigrations(ctx context.Context, conn *pgx.Conn) ([]DryRunStep, error) {
	plan, err := PlanMigrations(ctx, conn)
	if err != nil {
		return nil, err
	}
	if plan.Downgrade() {
		return nil, fmt.Errorf("store: the database has migrations this binary does not (%s); this is a downgrade",
			strings.Join(plan.Unknown, ", "))
	}
	steps := make([]DryRunStep, 0, len(plan.Pending))
	if len(plan.Pending) == 0 {
		return steps, nil
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `select set_config('lock_timeout', '5s', true)`); err != nil {
		return nil, err
	}
	noTx := map[string]bool{}
	for _, n := range plan.NoTransaction {
		noTx[n] = true
	}
	failed := false
	for _, name := range plan.Pending {
		step := DryRunStep{Name: name}
		switch {
		case failed:
			step.Outcome = "not_reached"
		case noTx[name]:
			step.Outcome = "skipped"
		default:
			body, err := migrationFS.ReadFile("migrations/" + name)
			if err != nil {
				return nil, err
			}
			start := time.Now()
			if _, err := tx.Exec(ctx, "savepoint dryrun"); err != nil {
				return nil, err
			}
			_, err = tx.Conn().PgConn().Exec(ctx, string(body)).ReadAll()
			step.Duration = time.Since(start)
			if err != nil {
				step.Outcome, step.Error = "failed", err.Error()
				failed = true
				_, _ = tx.Exec(ctx, "rollback to savepoint dryrun")
			} else {
				step.Outcome = "ok"
				_, _ = tx.Exec(ctx, "release savepoint dryrun")
			}
		}
		steps = append(steps, step)
	}
	if failed {
		return steps, ErrDryRunFailed
	}
	return steps, nil
}

// ApplyMigrations is Migrate under the name the upgrade tool uses.
func ApplyMigrations(ctx context.Context, conn *pgx.Conn) error { return Migrate(ctx, conn) }

// MigrationStatus is the support bundle's read of schema_migrations, through
// the system role (which may read it, 0002).
func (db *DB) MigrationStatus(ctx context.Context) (MigrationPlan, error) {
	names, err := migrationNames()
	if err != nil {
		return MigrationPlan{}, err
	}
	applied := map[string]bool{}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from schema_migrations`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return err
			}
			applied[n] = true
		}
		return rows.Err()
	})
	if err != nil {
		return MigrationPlan{}, err
	}
	return planFrom(names, applied), nil
}
