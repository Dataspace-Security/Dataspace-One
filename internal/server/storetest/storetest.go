// Package storetest brings up a real PostgreSQL for tests.
//
// The tenant boundary is a database feature, so the tests that verify it need a
// database. A mock would assert that our own mock enforces row-level security,
// which is worth nothing.
//
// One container is started per test binary, on first use.
package storetest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// TestPoolCapEnv is the override for TestPoolCapDefault. A local cluster that
// can spare connections (or a single test run that just wants the pools to
// size themselves) sets it; everything else gets the cap.
const TestPoolCapEnv = "DLP_TEST_MAX_CONNS"

// TestPoolCapDefault bounds every pool this harness opens, per test binary.
//
// The failure mode the cap exists for: many parallel `go test` binaries point
// at one local Postgres, and each opens its store pools at pgxpool's default
// size -- the greater of 4 or NumCPU -- for every package binary running at
// once. Five or ten of those against a server with a modest max_connections is
// "FATAL: sorry, too many clients already" with no way to tell which suite is
// wrong. Two connections per pool cover the serial workloads the suites do
// (InTenant/InSystem transactions, one at a time inside a test), and the
// override exists for a suite that turns out to need more.
//
// The cap is applied only on the test side. Production servers never import
// this package, and every production store.Open call leaves MaxConns zero, so
// pgxpool keeps its default there -- nothing changes on the server side, and
// deploy keeps owning pool sizing where it wants to.
const TestPoolCapDefault = 2

// TestPoolCap is the number of connections every pool a test binary opens is
// allowed to grow to: TestPoolCapDefault unless DLP_TEST_MAX_CONNS says
// otherwise. An operator who exports the variable -- to a large value, to
// restore the old behaviour while they work out why a suite stalls on a
// capped pool -- wins. An unparseable value falls back to the default rather
// than to no cap, because a silently no-cap shared cluster is the exact thing
// the cap exists to fix.
//
// It is a function, not the constant itself, so a test binary that wants the
// override sets one env var and every Open site in it honours it.
func TestPoolCap() int32 {
	if v := os.Getenv(TestPoolCapEnv); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return TestPoolCapDefault
		}
		return int32(n) // #nosec G109 -- test helper; value is a small configured count
	}
	return TestPoolCapDefault
}

// RolePassword is the single source of truth for the bootstrap role password
// shared by dlp_app, dlp_system and dlp_migrate. It matches the default
// deploy/bootstrap.sql falls back to (see that file's header): a test-only
// literal, because production sets real credentials when the DBA runs that
// script. This package and the e2e seed both read it from here rather than
// spelling the literal a second time; the seed's drift-guard test
// (e2e/cmd/seed) pins e2e/run.sh's DLP_E2E_ROLE_PASSWORD default to the same
// value so the two can't silently diverge.
const RolePassword = "change-me-in-production"

// RoleURL returns base with its credentials swapped for role:RolePassword, so
// the bootstrap role password is spelled in exactly one place (RolePassword).
// Every role-connection builder in this package goes through here.
func RoleURL(base, role string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse database url: %w", err)
	}
	u.User = url.UserPassword(role, RolePassword)
	return u.String(), nil
}

// Env is a prepared database: bootstrapped, migrated, and open.
type Env struct {
	DB *store.DB
	// AdminURL is a superuser connection, for inspecting catalogues and for
	// simulating an attacker who has bypassed the application entirely.
	AdminURL string
	// AppURL is the RLS-subject role the request path uses.
	AppURL string
	// SystemURL is the BYPASSRLS role.
	SystemURL string
}

var (
	once sync.Once
	env  *Env
	fail error
)

// Start returns the shared environment, starting PostgreSQL on first call.
//
// Without Docker or DLP_TEST_DATABASE_URL the calling test skips -- unless CI is
// set, where it fails instead. A silently skipped tenant isolation suite is
// worse than no suite: the build stays green while nothing is verified.
func Start(t testing.TB) *Env {
	t.Helper()

	e, err := TryStart()
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("database-backed tests cannot run: %v", err)
		}
		t.Skipf("skipping: needs Docker or DLP_TEST_DATABASE_URL (%v)", err)
	}
	return e
}

// TryStart is Start without a *testing.T, for use from TestMain. Callers must
// apply the same skip-locally, fail-in-CI rule Start implements.
func TryStart() (*Env, error) {
	once.Do(func() { env, fail = start() })
	return env, fail
}

func start() (*Env, error) {
	ctx := context.Background()

	adminURL := os.Getenv("DLP_TEST_DATABASE_URL")
	if adminURL == "" {
		startCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()

		container, err := tcpostgres.Run(startCtx, "postgres:16-alpine",
			tcpostgres.WithDatabase("dlp"),
			tcpostgres.WithUsername("postgres"),
			tcpostgres.WithPassword("postgres"),
			tcpostgres.BasicWaitStrategies(),
		)
		if err != nil {
			return nil, fmt.Errorf("start postgres: %w", err)
		}
		// Ryuk reaps the container when the test binary exits, so there is no
		// cleanup hook to forget.
		_ = testcontainers.TerminateContainer

		adminURL, err = container.ConnectionString(startCtx, "sslmode=disable")
		if err != nil {
			return nil, fmt.Errorf("connection string: %w", err)
		}
	}

	e := &Env{AdminURL: adminURL}
	var err error
	if e.AppURL, err = RoleURL(adminURL, "dlp_app"); err != nil {
		return nil, err
	}
	if e.SystemURL, err = RoleURL(adminURL, "dlp_system"); err != nil {
		return nil, err
	}
	migrateURL, err := RoleURL(adminURL, "dlp_migrate")
	if err != nil {
		return nil, err
	}

	if err := runBootstrap(ctx, adminURL); err != nil {
		return nil, err
	}
	if err := runMigrations(ctx, migrateURL); err != nil {
		return nil, err
	}

	// The cap keeps a shared server alive under a `go test ./...` of many
	// binaries; every other harness pool (the per-test opens below and in the
	// test files themselves) reads the same value.
	e.DB, err = store.Open(ctx, store.Config{AppURL: e.AppURL, SystemURL: e.SystemURL, MaxConns: TestPoolCap()})
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	return e, nil
}

// bootstrapLockKey serialises concurrent bootstrap.sql runs against a shared
// cluster -- see runBootstrap's own comment for why that situation arises at
// all. Arbitrary; it only has to be a fixed value every caller agrees on.
const bootstrapLockKey = 0x646c705f626f6f74

// bootstrap.sql is psql's file, not raw SQL: its \if/\set guards and :'var'
// substitution (see that file's own header for why they are there) are
// script-text substitution and meta-commands psql itself performs before
// anything reaches the server. A pgx connection speaking the wire protocol
// directly cannot interpret them -- a raw `conn.Exec` of the file's text
// fails with a syntax error at the first `\`, which is exactly what this
// package did until this comment's own commit, silently skipping (or, with
// CI=1, failing) every database-backed test the moment bootstrap.sql grew
// those guards. Shelling out to psql runs the identical file the identical
// way deploy/bootstrap.sh and README's manual walkthrough already do, rather
// than re-implementing a second, partial reader of it here.
//
// The roles bootstrap.sql creates are cluster-global, not per-database. Under
// DLP_TEST_DATABASE_URL -- a long-lived local database shared across test
// runs, which the Makefile's db-up documents as a supported alternative to a
// container per run -- every package's test binary provisions its own
// database against that same cluster, and `go test ./...`'s default
// parallelism runs several of those binaries at once. Two concurrent
// `create role ... if not exists` runs then race on Postgres's own role
// catalogue: one succeeds, the other fails with "tuple concurrently
// updated" rather than either silently doing nothing, exactly the mutation
// this package's own bootstrap fix had never been exercised against, since
// bootstrap.sql could not run through this path at all until that fix. Real
// deployments never run this file twice at once, so serialising it with a
// session-scoped advisory lock costs them nothing; every concurrent test
// binary now waits its turn instead of racing.
func runBootstrap(ctx context.Context, adminURL string) error {
	root, err := repoRoot()
	if err != nil {
		return err
	}
	path := filepath.Join(root, "deploy", "bootstrap.sql")

	if _, err := exec.LookPath("psql"); err != nil {
		return fmt.Errorf("psql not found on PATH, needed to run bootstrap.sql: %w", err)
	}

	lock, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return fmt.Errorf("connect as superuser: %w", err)
	}
	defer lock.Close(ctx)
	if _, err := lock.Exec(ctx, `select pg_advisory_lock($1)`, int64(bootstrapLockKey)); err != nil {
		return fmt.Errorf("acquire bootstrap lock: %w", err)
	}
	defer lock.Exec(context.Background(), `select pg_advisory_unlock($1)`, int64(bootstrapLockKey))

	cmd := exec.CommandContext(ctx, "psql", adminURL, "-v", "ON_ERROR_STOP=1", "-f", path) // #nosec G702 G204 -- test helper running psql against the test database
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("run bootstrap.sql: %w: %s", err, out)
	}
	return nil
}

func runMigrations(ctx context.Context, migrateURL string) error {
	conn, err := pgx.Connect(ctx, migrateURL)
	if err != nil {
		return fmt.Errorf("connect as dlp_migrate: %w", err)
	}
	defer conn.Close(ctx)

	if err := store.Migrate(ctx, conn); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

// AdminConn opens a superuser connection.
//
// Use it to read catalogues, or to play the part of an attacker who already has
// database access -- never to create fixtures, because state written with RLS
// bypassed would not exercise the write path being tested.
func (e *Env) AdminConn(t testing.TB) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), e.AdminURL)
	if err != nil {
		t.Fatalf("connect as superuser: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// NewTenant provisions a tenant with a unique slug, so tests can run in any
// order against a shared database without colliding.
func (e *Env) NewTenant(t testing.TB, name string) store.Tenant {
	t.Helper()
	// Random, not the clock. tenants.slug is unique across the whole database,
	// which every test package shares, and `go test ./...` runs those packages
	// concurrently. UnixNano looks like it carries enough entropy and does not:
	// on macOS it is microsecond-granular in practice -- a thousand reads here
	// produced thirty-eight distinct values -- so two tenants created in the same
	// microsecond by different packages collided, and the loser failed with a
	// duplicate key in whichever test happened to be running.
	slug := fmt.Sprintf("%s-%s", name, store.NewID())
	tenant, err := e.DB.CreateTenant(context.Background(), slug, name, "saas")
	if err != nil {
		t.Fatalf("create tenant %s: %v", name, err)
	}
	return tenant
}

// repoRoot walks up to the directory holding go.mod, so this package works from
// any test package's working directory.
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("storetest: no go.mod found above %s", dir)
		}
		dir = parent
	}
}

// Scratch is an empty, bootstrapped database with no migrations applied.
//
// The shared Env is fully migrated, which is right for almost every test and
// useless for one question: does an upgrade work on a database that already has
// rows in it? Answering that means building the schema part-way, seeding, and
// only then applying the rest -- so it needs a database of its own.
type Scratch struct {
	Name       string
	AdminURL   string
	MigrateURL string
	AppURL     string
	SystemURL  string
}

// NewScratch creates a uniquely named database, bootstraps it, and drops it when
// the test ends. Migrations are the caller's business.
func NewScratch(t testing.TB, label string) *Scratch {
	t.Helper()
	base := Start(t) // shares the container or DLP_TEST_DATABASE_URL discovery
	ctx := context.Background()

	// Random for the same reason NewTenant is: the clock repeats, and two
	// packages creating a scratch database in the same microsecond would collide
	// on CREATE DATABASE. Hyphens are not legal unquoted, so the uuid is stripped
	// to hex.
	name := fmt.Sprintf("dlp_scratch_%s_%s", label,
		strings.ReplaceAll(store.NewID().String(), "-", ""))

	admin, err := pgx.Connect(ctx, base.AdminURL)
	if err != nil {
		t.Fatalf("connect as superuser: %v", err)
	}
	defer admin.Close(ctx)

	// Identifier interpolation, because CREATE DATABASE takes no parameters. The
	// name is built here from a fixed format and a timestamp, never from input.
	if _, err := admin.Exec(ctx, `create database "`+name+`"`); err != nil {
		t.Fatalf("create scratch database: %v", err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), base.AdminURL)
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		// force, because a leaked pool connection would otherwise keep the
		// database alive and leak it into the next run.
		_, _ = c.Exec(context.Background(), `drop database if exists "`+name+`" with (force)`)
	})

	s := &Scratch{Name: name}
	if s.AdminURL, err = withDatabase(base.AdminURL, name, ""); err != nil {
		t.Fatal(err)
	}
	if s.MigrateURL, err = withDatabase(base.AdminURL, name, "dlp_migrate"); err != nil {
		t.Fatal(err)
	}
	if s.AppURL, err = withDatabase(base.AdminURL, name, "dlp_app"); err != nil {
		t.Fatal(err)
	}
	if s.SystemURL, err = withDatabase(base.AdminURL, name, "dlp_system"); err != nil {
		t.Fatal(err)
	}

	// Roles are cluster-wide and already exist, but schema ownership and the
	// revoke of CREATE are per database, so bootstrap has to run in this one too.
	if err := runBootstrap(ctx, s.AdminURL); err != nil {
		t.Fatalf("bootstrap scratch database: %v", err)
	}
	return s
}

// NewIsolatedEnv is a fully migrated database of this test's own, with a store
// open on it.
//
// The shared Env is right for almost everything and is much faster: tests scope
// their work to a tenant they created, and tenants cannot see each other. The
// exception is anything whose subject is the *deployment* -- seat counts across
// every tenant, the singleton identity row, the clock high-water mark. There is
// no tenant to scope those to, so two such tests sharing a database read each
// other's rows as their own. They need a database each.
func NewIsolatedEnv(t testing.TB, label string) *Env {
	t.Helper()
	s := NewScratch(t, label)
	ctx := context.Background()

	if err := runMigrations(ctx, s.MigrateURL); err != nil {
		t.Fatalf("migrate scratch database: %v", err)
	}
	db, err := store.Open(ctx, store.Config{AppURL: s.AppURL, SystemURL: s.SystemURL, MaxConns: TestPoolCap()})
	if err != nil {
		t.Fatalf("open scratch database: %v", err)
	}
	t.Cleanup(db.Close)

	return &Env{DB: db, AdminURL: s.AdminURL, AppURL: s.AppURL, SystemURL: s.SystemURL}
}

// Conn opens a connection to the scratch database as the named role, closed when
// the test ends.
func (s *Scratch) Conn(t testing.TB, role string) *pgx.Conn {
	t.Helper()
	url := s.AdminURL
	switch role {
	case "dlp_migrate":
		url = s.MigrateURL
	case "dlp_app":
		url = s.AppURL
	case "dlp_system":
		url = s.SystemURL
	}
	conn, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatalf("connect to scratch as %s: %v", role, err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func withDatabase(base, name, role string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse database url: %w", err)
	}
	u.Path = "/" + name
	if role != "" {
		u.User = url.UserPassword(role, RolePassword)
	}
	return u.String(), nil
}
