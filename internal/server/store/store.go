// Package store is the control plane's PostgreSQL layer.
//
// The tenant boundary lives in the database, not in this package: every
// tenant-scoped table has row-level security keyed to app_current_tenant(), so
// a query that forgets its tenant filter returns nothing instead of returning
// someone else's data. See docs/adr/0003-multi-tenancy.md.
//
// This package's job is to make sure the session variable those policies read is
// always set correctly and can never outlive the work it was set for.
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNoTenant is returned when a tenant-scoped operation is attempted without a
// tenant. It is deliberately not "fall back to no filter".
var ErrNoTenant = errors.New("store: no tenant in context")

// DB holds the two pools the control plane uses.
type DB struct {
	// app is subject to RLS. Everything on the request path uses it.
	app *pgxpool.Pool
	// system holds BYPASSRLS. It exists for the few genuinely cross-tenant
	// operations -- provisioning a tenant, resolving an enrollment token before
	// a tenant is known, retention sweeps. Separate pool, separate method, so
	// that using it is conspicuous in a diff.
	system *pgxpool.Pool
}

// Config carries the two connection strings. They must name different roles;
// pointing both at a BYPASSRLS role silently removes the tenant boundary, which
// is exactly the kind of thing that is discovered a year later.
//
// MaxConns, when positive, caps the size of each pool Open builds. Zero -- the
// value every production call site passes -- leaves pgxpool's own default in
// place, so a caller that does not set it gets exactly today's behaviour. The
// test harness sets it, because many parallel `go test` binaries each opening
// a pool at the default size (the greater of 4 or NumCPU) exhausts a shared
// server's max_connections, and the suites start failing with "too many
// clients already" rather than running. It wins over a pool_max_conns carried
// in the connection string itself: a caller that sets this field wants a bound
// that holds.
type Config struct {
	AppURL    string
	SystemURL string
	MaxConns  int32
}

func Open(ctx context.Context, cfg Config) (*DB, error) {
	if cfg.AppURL == "" {
		return nil, errors.New("store: AppURL is required")
	}
	app, err := openPool(ctx, cfg.AppURL, cfg.MaxConns)
	if err != nil {
		return nil, fmt.Errorf("store: open app pool: %w", err)
	}
	if err := app.Ping(ctx); err != nil {
		app.Close()
		return nil, fmt.Errorf("store: ping app pool: %w", err)
	}

	db := &DB{app: app}

	if cfg.SystemURL != "" {
		system, err := openPool(ctx, cfg.SystemURL, cfg.MaxConns)
		if err != nil {
			app.Close()
			return nil, fmt.Errorf("store: open system pool: %w", err)
		}
		if err := system.Ping(ctx); err != nil {
			app.Close()
			system.Close()
			return nil, fmt.Errorf("store: ping system pool: %w", err)
		}
		db.system = system
	}

	return db, nil
}

// openPool builds a pool on connString, capping it at maxConns when that is
// positive and otherwise handing the string to pgxpool exactly as before.
func openPool(ctx context.Context, connString string, maxConns int32) (*pgxpool.Pool, error) {
	if maxConns <= 0 {
		return pgxpool.New(ctx, connString)
	}
	pcfg, err := pgxpool.ParseConfig(connString)
	if err != nil {
		return nil, err
	}
	pcfg.MaxConns = maxConns
	return pgxpool.NewWithConfig(ctx, pcfg)
}

func (db *DB) Close() {
	if db.app != nil {
		db.app.Close()
	}
	if db.system != nil {
		db.system.Close()
	}
}

// InTenant runs fn in a transaction bound to tenantID.
//
// The binding uses set_config(..., is_local => true), so it is scoped to this
// transaction and reverts on commit or rollback. That matters more than it
// looks: with a session-level SET, a handler that panics between SET and RESET
// hands the next borrower of that pooled connection a live tenant binding, and
// the tenant boundary is gone with no error anywhere. There is no code path here
// that can leave a connection carrying a tenant.
func (db *DB) InTenant(ctx context.Context, tenantID uuid.UUID, fn func(context.Context, pgx.Tx) error) error {
	if tenantID == uuid.Nil {
		return ErrNoTenant
	}
	return db.inTx(ctx, db.app, func(ctx context.Context, tx pgx.Tx) error {
		// The signed-in person whose request this is, when there is one, is
		// bound beside the tenant in the same statement (no extra round
		// trip), so a trigger can say who made a change: 0181's rollout
		// history records whether a ring was promoted by a person or by the
		// promoter on its own. Empty for background work.
		actorID, actorEmail := "", ""
		if p, err := tenancy.FromContext(ctx); err == nil && p.UserID != uuid.Nil {
			actorID, actorEmail = p.UserID.String(), p.Email
		}
		// The reason a person gave for a rollout move (WithMoveNote), for
		// 0278's history row; empty for every other transaction.
		moveNote, _ := ctx.Value(moveNoteKey{}).(string)
		if _, err := tx.Exec(ctx, `select set_config('app.tenant_id', $1, true),
			set_config('app.actor_id', $2, true), set_config('app.actor_email', $3, true),
			set_config('app.move_note', $4, true)`,
			tenantID.String(), actorID, actorEmail, moveNote); err != nil {
			return fmt.Errorf("store: bind tenant: %w", err)
		}
		return fn(ctx, tx)
	})
}

type moveNoteKey struct{}

// WithMoveNote carries the reason a person gave for promoting a rollout into
// the transactions run with ctx, so the rollout history (rollout_moves, 0278)
// records it on the promote row as the audit log does. An empty note is the
// same as none.
func WithMoveNote(ctx context.Context, note string) context.Context {
	return context.WithValue(ctx, moveNoteKey{}, note)
}

// InSystem runs fn with RLS bypassed.
//
// Every call site is a place where the tenant boundary is deliberately not
// enforced, so each one deserves a comment saying why. Prefer InTenant.
func (db *DB) InSystem(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	if db.system == nil {
		return errors.New("store: no system pool configured")
	}
	return db.inTx(ctx, db.system, fn)
}

func (db *DB) inTx(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, pgx.Tx) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer func() {
		// Rollback after a successful commit is a no-op; this is the panic and
		// early-return path.
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()

	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

// AppPool exposes the RLS-subject pool for health checks and tests.
func (db *DB) AppPool() *pgxpool.Pool { return db.app }

// NewID returns a UUIDv7: time-ordered like a ULID, so it indexes well and sorts
// by creation, without leaking row counts the way a sequential integer does.
func NewID() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		// NewV7 fails only if the system entropy source fails, in which case
		// nothing else in a security product is trustworthy either.
		panic(fmt.Sprintf("store: uuid generation failed: %v", err))
	}
	return id
}
