package store_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5"
)

var (
	env    *storetest.Env
	testDB *store.DB
	appURL string
)

func TestMain(m *testing.M) {
	e, err := storetest.TryStart()
	if err != nil {
		// Skip locally, fail in CI. A tenant isolation suite that quietly does
		// not run is the worst of both worlds: no verification, green build.
		if os.Getenv("CI") != "" {
			fmt.Fprintf(os.Stderr, "tenant isolation suite could not start PostgreSQL: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr,
			"SKIP: tenant isolation suite needs Docker or DLP_TEST_DATABASE_URL (%v)\n", err)
		os.Exit(0)
	}

	env, testDB, appURL = e, e.DB, e.AppURL
	os.Exit(m.Run())
}

func adminConn(t *testing.T) *pgx.Conn              { return env.AdminConn(t) }
func newTenant(t *testing.T, n string) store.Tenant { return env.NewTenant(t, n) }
