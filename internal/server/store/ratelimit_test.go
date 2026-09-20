package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/storetest"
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
