package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// loginTestKey returns a key unique to this call. login_rate_limits is not
// tenant-scoped, and with DLP_TEST_DATABASE_URL the database outlives any one
// `go test` invocation (including a repeat run under -count=N in the same
// process) -- a key built from a test's name alone collides with that same
// test's own bucket left over from an earlier run, inside the same window.
func loginTestKey() string {
	return "login-test:" + uuid.NewString()
}

func TestRecordLoginAttemptCountsWithinAWindow(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	key := loginTestKey()
	now := time.Now()

	for want := 1; want <= 4; want++ {
		got, err := env.DB.RecordLoginAttempt(ctx, key, time.Minute, now)
		if err != nil {
			t.Fatalf("attempt %d: %v", want, err)
		}
		if got != want {
			t.Fatalf("attempt %d reported count %d, want %d", want, got, want)
		}
		now = now.Add(time.Second)
	}
}

// TestRecordLoginAttemptResetsAfterTheWindowRollsOver: a caller past the
// limit five minutes ago is not still throttled now. Without a reset, a
// bucket that once tripped would stay tripped forever, which is a
// self-inflicted denial of service against whoever shares that key next --
// on a client-IP key, every future tenant of that address.
func TestRecordLoginAttemptResetsAfterTheWindowRollsOver(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	key := loginTestKey()
	start := time.Now()

	for range 5 {
		if _, err := env.DB.RecordLoginAttempt(ctx, key, time.Minute, start); err != nil {
			t.Fatal(err)
		}
	}

	// Well past the window.
	later := start.Add(2 * time.Minute)
	got, err := env.DB.RecordLoginAttempt(ctx, key, time.Minute, later)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1 {
		t.Fatalf("first attempt after the window rolled over reports count %d, want 1", got)
	}
}

func TestRecordLoginAttemptKeysAreIndependent(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	now := time.Now()
	keyA := loginTestKey()
	keyB := loginTestKey()

	for range 3 {
		if _, err := env.DB.RecordLoginAttempt(ctx, keyA, time.Minute, now); err != nil {
			t.Fatal(err)
		}
	}

	got, err := env.DB.RecordLoginAttempt(ctx, keyB, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1 {
		t.Fatalf("a fresh key's first attempt reports count %d, want 1 -- one caller's attempts "+
			"are bleeding into another's bucket", got)
	}
}

// TestRecordLoginAttemptAtTheWindowBoundaryStillCounts: a window_start that
// is exactly `window` old is the edge the SQL's `>` has to get right. Older
// than the window resets; anything still inside it, however close to the
// edge, counts.
func TestRecordLoginAttemptAtTheWindowBoundaryStillCounts(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	key := loginTestKey()
	start := time.Now()
	if _, err := env.DB.RecordLoginAttempt(ctx, key, time.Minute, start); err != nil {
		t.Fatal(err)
	}

	justInside := start.Add(59 * time.Second)
	got, err := env.DB.RecordLoginAttempt(ctx, key, time.Minute, justInside)
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("an attempt one second inside the window reports count %d, want 2", got)
	}
}

// --- Per-tenant ingest volume -----------------------------------------------

func TestRecordIngestVolumeAccumulatesEventCountsWithinAWindow(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenant := env.NewTenant(t, "ingest-vol-"+uuid.NewString())
	now := time.Now()

	got, err := env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, now, 40)
	if err != nil {
		t.Fatal(err)
	}
	if got != 40 {
		t.Fatalf("first batch reports %d, want 40", got)
	}

	got, err = env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, now.Add(time.Second), 25)
	if err != nil {
		t.Fatal(err)
	}
	if got != 65 {
		t.Fatalf("second batch reports %d, want 65 (40 + 25, same window)", got)
	}
}

// TestRecordIngestVolumeResetsAfterTheWindowRollsOver: a tenant that burst
// past its budget five minutes ago is not still throttled now -- the same
// reset behaviour RecordLoginAttempt already proves, for the same reason:
// a bucket that never resets is a self-inflicted denial of service against
// that tenant from then on.
func TestRecordIngestVolumeResetsAfterTheWindowRollsOver(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenant := env.NewTenant(t, "ingest-reset-"+uuid.NewString())
	start := time.Now()

	if _, err := env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, start, 500); err != nil {
		t.Fatal(err)
	}

	later := start.Add(2 * time.Minute)
	got, err := env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, later, 30)
	if err != nil {
		t.Fatal(err)
	}
	if got != 30 {
		t.Fatalf("first batch after the window rolled over reports %d, want 30", got)
	}
}

// TestRecordIngestVolumeTenantsAreIndependent: one tenant's burst must never
// count against another's budget -- otherwise a shared database's noisy
// tenant becomes a way to throttle everyone else too, exactly what the
// per-tenant limit exists to prevent.
func TestRecordIngestVolumeTenantsAreIndependent(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenantA := env.NewTenant(t, "ingest-a-"+uuid.NewString())
	tenantB := env.NewTenant(t, "ingest-b-"+uuid.NewString())
	now := time.Now()

	if _, err := env.DB.RecordIngestVolume(ctx, tenantA.ID, time.Minute, now, 900); err != nil {
		t.Fatal(err)
	}

	got, err := env.DB.RecordIngestVolume(ctx, tenantB.ID, time.Minute, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got != 10 {
		t.Fatalf("tenant B's first batch reports %d, want 10 -- tenant A's volume bled into its bucket", got)
	}
}
