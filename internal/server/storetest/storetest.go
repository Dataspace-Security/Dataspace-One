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
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// bootstrapPassword matches deploy/bootstrap.sql. Test-only; production sets
// real credentials when the DBA runs that script.
const bootstrapPassword = "change-me-in-production"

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
	if e.AppURL, err = urlAs(adminURL, "dlp_app"); err != nil {
		return nil, err
	}
	if e.SystemURL, err = urlAs(adminURL, "dlp_system"); err != nil {
		return nil, err
	}
	migrateURL, err := urlAs(adminURL, "dlp_migrate")
	if err != nil {
		return nil, err
	}

	if err := runBootstrap(ctx, adminURL); err != nil {
		return nil, err
	}
	if err := runMigrations(ctx, migrateURL); err != nil {
		return nil, err
	}

	e.DB, err = store.Open(ctx, store.Config{AppURL: e.AppURL, SystemURL: e.SystemURL})
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	return e, nil
}

func runBootstrap(ctx context.Context, adminURL string) error {
	root, err := repoRoot()
	if err != nil {
		return err
	}
	body, err := os.ReadFile(filepath.Join(root, "deploy", "bootstrap.sql"))
	if err != nil {
		return fmt.Errorf("read bootstrap.sql: %w", err)
	}

	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return fmt.Errorf("connect as superuser: %w", err)
	}
	defer conn.Close(ctx)

	if _, err := conn.PgConn().Exec(ctx, string(body)).ReadAll(); err != nil {
		return fmt.Errorf("run bootstrap.sql: %w", err)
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
	slug := fmt.Sprintf("%s-%d", name, time.Now().UnixNano())
	tenant, err := e.DB.CreateTenant(context.Background(), slug, name, "saas")
	if err != nil {
		t.Fatalf("create tenant %s: %v", name, err)
	}
	return tenant
}

func urlAs(base, role string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse database url: %w", err)
	}
	u.User = url.UserPassword(role, bootstrapPassword)
	return u.String(), nil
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
