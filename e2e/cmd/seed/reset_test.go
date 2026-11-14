package main

import (
	"context"
	"sort"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5"
)

// TestResetPreservesMigrationSeededStaticRows is the regression guard for the
// "reset wipes migration-seeded static data" hazard: re-running
// resetIfSeeded against an already-seeded database must empty the tenant
// fixture but keep the deployment-static rows that migration 0069 seeds into
// feature_prices.
//
// It is DB-backed against a throwaway database: NewIsolatedEnv creates a
// freshly migrated, uniquely named database and drops it when the test ends,
// so the assertion runs against real migration output rather than a
// hand-built fixture.
func TestResetPreservesMigrationSeededStaticRows(t *testing.T) {
	ctx := context.Background()
	env := storetest.NewIsolatedEnv(t, "seedreset")
	admin := env.AdminConn(t)

	// Precondition: migration 0069 has already seeded the static catalogue, so
	// there is something the reset would have to preserve.
	before, err := staticPriceSet(ctx, admin)
	if err != nil {
		t.Fatalf("read feature_prices before reset: %v", err)
	}
	if len(before) == 0 {
		t.Fatalf("precondition failed: migration 0069 seeds feature_prices, found 0 rows")
	}

	// A seeded tenant is what makes resetIfSeeded do anything: it truncates
	// only when the seed's tenant is already present.
	if _, err := env.DB.CreateTenant(ctx, tenantSlug, tenantName, "saas"); err != nil {
		t.Fatalf("create the seed's tenant: %v", err)
	}

	// The re-seed: it must empty the fixture and keep the static catalogue.
	if err := resetIfSeeded(ctx, env.AdminURL); err != nil {
		t.Fatalf("resetIfSeeded: %v", err)
	}

	// The migration-seeded static rows survived the TRUNCATE.
	after, err := staticPriceSet(ctx, admin)
	if err != nil {
		t.Fatalf("read feature_prices after reset: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("feature_prices lost rows across re-seed: had %d (%v), now %d (%v)",
			len(before), before, len(after), after)
	}

	// ...and the fixture was actually emptied, so the reset still does its job
	// rather than being a no-op that merely spared the static tables.
	var tenants int
	if err := admin.QueryRow(ctx, `select count(*) from tenants`).Scan(&tenants); err != nil {
		t.Fatalf("count tenants after reset: %v", err)
	}
	if tenants != 0 {
		t.Fatalf("re-seed did not empty the tenant fixture: tenants = %d, want 0", tenants)
	}
}

// staticPriceSet returns feature_prices' (product, feature) keys, sorted, so a
// before/after comparison is order-insensitive.
func staticPriceSet(ctx context.Context, admin *pgx.Conn) ([]string, error) {
	rows, err := admin.Query(ctx, `select product || '/' || feature from feature_prices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}
