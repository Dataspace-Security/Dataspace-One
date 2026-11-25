package store_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Running more than one control plane at once.
//
// Fourteen places in this codebase carry a comment saying a worker or a write is
// safe on every replica. Each of those is a claim about what happens when two
// processes do the same thing at the same moment, and until this file existed
// not one of them had been run that way. They were reviewed, not tested -- which
// for concurrency is the same as not tested, because the failure only appears
// under a race that ordinary tests never create.
//
// Every test here starts its workers on a barrier so they collide on purpose,
// and asserts an invariant rather than a count of successes. "Both calls
// returned no error" is not the property; "the enrollment token was used twice
// when it permitted one use" is.
//
// A note on what these can and cannot show. A test that passes proves the race
// did not occur in this run, not that it cannot. They are run with -race, they
// use enough goroutines to make a window of a few microseconds likely to be hit,
// and where the protection is a database mechanism -- an advisory lock, a unique
// constraint, `for update skip locked` -- the test is really there to prove the
// mechanism is still present and still applies to this statement.

// racers runs fn n times concurrently, releasing them all at once, and returns
// every result in completion order.
func racers[T any](t *testing.T, n int, fn func(i int) (T, error)) ([]T, []error) {
	t.Helper()

	var (
		start sync.WaitGroup
		done  sync.WaitGroup
		mu    sync.Mutex
	)
	start.Add(1)
	done.Add(n)

	results := make([]T, 0, n)
	errs := make([]error, 0, n)

	for i := range n {
		go func() {
			defer done.Done()
			start.Wait() // every goroutine is parked here before any work begins
			v, err := fn(i)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			results = append(results, v)
		}()
	}

	start.Done()
	done.Wait()
	return results, errs
}

// --- The audit chain -------------------------------------------------------

// The most consequential of the claims. The audit log is a hash chain, every
// compliance control rests on it verifying, and two appends that read the same
// predecessor produce two rows claiming one position -- after which the chain
// verifies for neither and there is no way to tell which row was the forgery.
//
// The protection is a per-tenant transaction-scoped advisory lock.
func TestConcurrentAuditAppendsProduceAChainThatVerifies(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-audit")

	const writers = 24
	_, errs := racers(t, writers, func(i int) (store.AuditEntry, error) {
		return env.DB.AppendAudit(ctx, store.AuditEntry{
			TenantID:   tenant.ID,
			Action:     "device.enroll",
			TargetType: "device",
			TargetID:   fmt.Sprintf("device-%d", i),
			Detail:     []byte(fmt.Sprintf(`{"worker":%d}`, i)),
		})
	})
	if len(errs) > 0 {
		t.Fatalf("%d appends failed, first: %v", len(errs), errs[0])
	}

	// The chain verifies. This is the assertion that matters: VerifyAuditChain
	// walks the rows in sequence and recomputes every hash.
	n, err := env.DB.VerifyAuditChain(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("the chain does not verify after %d concurrent appends: %v", writers, err)
	}
	if n != writers {
		t.Fatalf("chain has %d rows, want %d", n, writers)
	}

	// And the sequence numbers are 1..n with no gaps and no repeats. A chain can
	// verify while having lost a row if the loss was at the head, so this is a
	// separate question from the hashes.
	conn := env.AdminConn(t)
	var distinct, maxSeq int64
	if err := conn.QueryRow(ctx, `
		select count(distinct seq), coalesce(max(seq), 0) from audit_log where tenant_id = $1`,
		tenant.ID).Scan(&distinct, &maxSeq); err != nil {
		t.Fatalf("read sequence: %v", err)
	}
	if distinct != writers || maxSeq != writers {
		t.Fatalf("%d distinct sequence numbers ending at %d, want %d ending at %d",
			distinct, maxSeq, writers, writers)
	}
}

// The lock is per tenant, so tenants must not serialise behind each other. This
// is a liveness claim rather than a safety one, and it is the reason the lock
// key is the tenant id: a deployment hosting a bank and its subsidiaries would
// otherwise have one tenant's audit rate cap the whole installation.
func TestAuditAppendsInDifferentTenantsDoNotBlockEachOther(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenants := make([]store.Tenant, 4)
	for i := range tenants {
		tenants[i] = newTenant(t, fmt.Sprintf("audit-parallel-%d", i))
	}

	_, errs := racers(t, len(tenants)*6, func(i int) (store.AuditEntry, error) {
		return env.DB.AppendAudit(ctx, store.AuditEntry{
			TenantID: tenants[i%len(tenants)].ID,
			Action:   "policy.update",
			Detail:   []byte(`{}`),
		})
	})
	if len(errs) > 0 {
		t.Fatalf("%d appends failed, first: %v", len(errs), errs[0])
	}

	for _, tenant := range tenants {
		n, err := env.DB.VerifyAuditChain(ctx, tenant.ID)
		if err != nil {
			t.Fatalf("tenant %s chain does not verify: %v", tenant.Slug, err)
		}
		if n != 6 {
			t.Fatalf("tenant %s has %d rows, want 6", tenant.Slug, n)
		}
	}
}

// --- Enrollment tokens -----------------------------------------------------

// A security property, not a consistency one. An enrollment token is use-capped
// so that a token which leaks -- pasted into a ticket, left in a build log --
// can only mint as many devices as it was issued for. If two agents redeeming
// simultaneously can both get past a one-use cap, the cap is decoration and the
// blast radius of a leaked token is the whole fleet.
func TestAUseCappedTokenCannotBeRedeemedBeyondItsCap(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-tokencap")

	const cap = 3
	const attempts = 20

	plaintext := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, plaintext); err != nil {
		t.Fatal(err)
	}
	hash := []byte(fmt.Sprintf("%x", plaintext))[:32]

	if _, err := env.DB.CreateEnrollmentToken(ctx, store.EnrollmentToken{
		TenantID:  tenant.ID,
		Label:     "branch rollout",
		MaxUses:   cap,
		ExpiresAt: time.Now().Add(time.Hour),
	}, hash); err != nil {
		t.Fatalf("create token: %v", err)
	}

	now := time.Now()
	ok, failures := racers(t, attempts, func(int) (store.Redemption, error) {
		return env.DB.RedeemEnrollmentToken(ctx, hash, now)
	})

	if len(ok) != cap {
		t.Fatalf("a %d-use token was redeemed %d times under %d concurrent attempts; "+
			"the use cap does not hold and a leaked token is worth the whole fleet",
			cap, len(ok), attempts)
	}
	for _, err := range failures {
		if !errors.Is(err, store.ErrTokenNotUsable) {
			t.Fatalf("a losing redemption failed with %v, want ErrTokenNotUsable", err)
		}
	}

	// And the stored count agrees, so nothing incremented past the cap and then
	// rolled back into an inconsistent row.
	conn := env.AdminConn(t)
	var uses int
	if err := conn.QueryRow(ctx,
		`select uses from enrollment_tokens where token_hash = $1`, hash).Scan(&uses); err != nil {
		t.Fatalf("read uses: %v", err)
	}
	if uses != cap {
		t.Fatalf("token records %d uses, want %d", uses, cap)
	}
}

// A revoked token must lose every race. Revocation is what an operator reaches
// for when a token has leaked, and a redemption in flight at that moment is
// exactly the case they are worried about.
func TestARevokedTokenLosesEveryRace(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-revoked")

	hash := []byte(uuid.NewString() + uuid.NewString())[:32]
	tok, err := env.DB.CreateEnrollmentToken(ctx, store.EnrollmentToken{
		TenantID: tenant.ID, Label: "leaked", MaxUses: 0,
		ExpiresAt: time.Now().Add(time.Hour),
	}, hash)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if err := env.DB.RevokeEnrollmentToken(ctx, tenant.ID, tok.ID, time.Now()); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	now := time.Now()
	ok, _ := racers(t, 16, func(int) (store.Redemption, error) {
		return env.DB.RedeemEnrollmentToken(ctx, hash, now)
	})
	if len(ok) != 0 {
		t.Fatalf("a revoked token was redeemed %d times", len(ok))
	}
}

// --- Device enrollment -----------------------------------------------------

// A reinstalled agent lands on its existing device row rather than creating a
// second one -- that is what stops a machine consuming two licence seats and
// splitting its history. The upsert is on (tenant_id, machine_id), and two
// enrollments of the same machine arriving together is not hypothetical: it is
// an installer retried because the first attempt appeared to hang.
func TestConcurrentEnrollmentsOfOneMachineProduceOneDevice(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-enroll")

	const attempts = 12
	devices, errs := racers(t, attempts, func(i int) (store.Device, error) {
		return env.DB.EnrollDevice(ctx, store.Device{
			TenantID:  tenant.ID,
			MachineID: "HARDWARE-UUID-1",
			Hostname:  fmt.Sprintf("laptop-attempt-%d", i),
			OS:        "windows",
		})
	})
	if len(errs) > 0 {
		t.Fatalf("%d enrollments failed, first: %v", len(errs), errs[0])
	}

	// Every attempt got the same device id back.
	ids := map[uuid.UUID]bool{}
	for _, d := range devices {
		ids[d.ID] = true
	}
	if len(ids) != 1 {
		t.Fatalf("%d concurrent enrollments of one machine produced %d device ids; "+
			"that is %d licence seats for one laptop", attempts, len(ids), len(ids))
	}

	conn := env.AdminConn(t)
	var rows int
	if err := conn.QueryRow(ctx,
		`select count(*) from devices where tenant_id = $1 and machine_id = $2`,
		tenant.ID, "HARDWARE-UUID-1").Scan(&rows); err != nil {
		t.Fatalf("count devices: %v", err)
	}
	if rows != 1 {
		t.Fatalf("%d device rows for one machine id", rows)
	}
}

// --- Event ingest ----------------------------------------------------------

// Delivery is at-least-once by design: an agent that does not see an
// acknowledgement re-sends, and a SIEM deduplicates. The control plane has to do
// the same, and two replicas receiving the same retry at once is the ordinary
// shape of that -- an agent behind a load balancer retrying into a different
// instance.
func TestConcurrentIngestOfOneEventStoresItOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-ingest")

	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	eventID := uuid.NewString()
	occurred := time.Now().UTC().Truncate(time.Microsecond)
	score := func(int) (int, json.RawMessage) { return 40, nil }

	const attempts = 10
	results, errs := racers(t, attempts, func(int) (store.IngestResult, error) {
		return env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
			EventID:    eventID,
			DeviceID:   device.ID,
			OccurredAt: occurred,
			Channel:    "usb",
			Operation:  "write",
			Verdict:    "log",
		}, score)
	})
	if len(errs) > 0 {
		t.Fatalf("%d ingests failed, first: %v", len(errs), errs[0])
	}

	stored := 0
	for _, r := range results {
		if !r.Duplicate {
			stored++
		}
	}
	if stored != 1 {
		t.Fatalf("%d of %d concurrent ingests of one event id were treated as new",
			stored, attempts)
	}

	conn := env.AdminConn(t)
	var rows int
	if err := conn.QueryRow(ctx,
		`select count(*) from events where tenant_id = $1 and event_id = $2`,
		tenant.ID, eventID).Scan(&rows); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if rows != 1 {
		t.Fatalf("%d event rows for one event id", rows)
	}
}

// TestConcurrentIngestSharesOneQuotaBucketAndDedupes ties the two ingest
// invariants together on one shared database, which is what proves the
// hardened quota is a property of the tenant's row and not of a process. N
// ingest paths -- the shape of several replicas behind a load balancer -- each
// record the same batch's volume against RecordIngestVolume AND store the same
// repeated event through IngestEvent at the same instant. Afterwards exactly
// one event row exists (dedupe held across every path), and the tenant's
// window total is the sum of every path's volume (one bucket, not one per
// process). A per-process counter would pass TestConcurrentIngestOfOneEvent...
// and still be wrong here, because each replica would keep its own tally and no
// single one would reflect the fleet's load -- which is the whole reason the
// quota is enforced on a shared Postgres row.
func TestConcurrentIngestSharesOneQuotaBucketAndDedupes(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-ingest-quota")

	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	eventID := uuid.NewString()
	occurred := time.Now().UTC().Truncate(time.Microsecond)
	now := time.Now()
	score := func(int) (int, json.RawMessage) { return 40, nil }

	const paths = 10
	const eventsPerPath = 7

	type outcome struct {
		total     int  // running window total this path saw
		duplicate bool // whether its IngestEvent was told the event already existed
	}
	results, errs := racers(t, paths, func(int) (outcome, error) {
		total, err := env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, now, eventsPerPath)
		if err != nil {
			return outcome{}, err
		}
		res, err := env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
			EventID:    eventID,
			DeviceID:   device.ID,
			OccurredAt: occurred,
			Channel:    "usb",
			Operation:  "write",
			Verdict:    "log",
		}, score)
		if err != nil {
			return outcome{}, err
		}
		return outcome{total: total, duplicate: res.Duplicate}, nil
	})
	if len(errs) > 0 {
		t.Fatalf("%d ingest paths failed, first: %v", len(errs), errs[0])
	}

	// Dedupe: exactly one path stored the event, the rest saw a duplicate.
	stored := 0
	for _, r := range results {
		if !r.duplicate {
			stored++
		}
	}
	if stored != 1 {
		t.Fatalf("%d of %d concurrent paths stored the repeated event as new; dedupe did not hold "+
			"across the shared database", stored, paths)
	}
	var rows int
	conn := env.AdminConn(t)
	if err := conn.QueryRow(ctx,
		`select count(*) from events where tenant_id = $1 and event_id = $2`,
		tenant.ID, eventID).Scan(&rows); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if rows != 1 {
		t.Fatalf("%d event rows for one event id across %d paths", rows, paths)
	}

	// One quota bucket: the running totals every path saw are the distinct
	// multiples of eventsPerPath from one bucket counting all of them, and the
	// final total is the full sum -- not paths separate per-process tallies.
	seen := map[int]bool{}
	for _, r := range results {
		if r.total%eventsPerPath != 0 {
			t.Fatalf("running total %d is not a multiple of %d; a partial update landed", r.total, eventsPerPath)
		}
		seen[r.total] = true
	}
	if len(seen) != paths {
		t.Fatalf("%d distinct running totals across %d paths, want %d: the quota bucket is not shared",
			len(seen), paths, paths)
	}
	final, err := env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, now, 0)
	if err != nil {
		t.Fatalf("read back window total: %v", err)
	}
	if want := paths * eventsPerPath; final != want {
		t.Fatalf("tenant window total = %d after %d paths of %d events, want %d: the volume is not "+
			"accumulating into one shared bucket", final, paths, eventsPerPath, want)
	}
}

// --- Compliance snapshots --------------------------------------------------

// The daily point-in-time record runs on every replica with no lease, because
// the only failure mode -- running twice -- is settled by a unique constraint on
// (tenant, date). That is a claim about what the second writer sees: it must be
// told it did not take the snapshot, not handed an error that a worker would log
// as a failure every midnight on every replica but one.
func TestOnlyOneReplicaFilesTheDailySnapshot(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-snapshot")

	on := time.Date(2026, 3, 12, 0, 0, 0, 0, time.UTC)
	const replicas = 8

	taken, errs := racers(t, replicas, func(i int) (bool, error) {
		return env.DB.PutComplianceSnapshot(ctx, store.ComplianceSnapshot{
			TenantID:  tenant.ID,
			TakenOn:   on,
			TakenAt:   time.Now(),
			Satisfied: 11,
			Total:     24,
			Document:  json.RawMessage(fmt.Sprintf(`{"replica":%d}`, i)),
		})
	})
	if len(errs) > 0 {
		t.Fatalf("%d snapshot writes errored, first: %v; the losing replica must be told "+
			"it lost, not handed a failure to log every midnight", len(errs), errs[0])
	}

	wrote := 0
	for _, ok := range taken {
		if ok {
			wrote++
		}
	}
	if wrote != 1 {
		t.Fatalf("%d of %d replicas believe they filed the snapshot", wrote, replicas)
	}

	history, err := env.DB.ComplianceHistory(ctx, tenant.ID, 10)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("%d snapshots stored for one date", len(history))
	}
}

// --- Retention -------------------------------------------------------------

// Nothing is deleted twice and nothing that should have gone is left behind, with
// four sweepers running at once.
//
// Worth being precise about what provides that, because it is not what the
// comment on the sweep says. Exactly-once comes from the DELETE: a blocked `for
// update` re-reads its row after the other transaction commits and finds it
// already gone. Removing `skip locked` leaves this test passing, which mutation
// testing showed. The liveness property `skip locked` actually buys has its own
// test below.
func TestTwoRetentionSweepersDeleteEveryRowExactlyOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-retention")

	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	// Events well past any window.
	const old = 60
	conn := env.AdminConn(t)
	for i := range old {
		if _, err := conn.Exec(ctx, `
			insert into events (id, tenant_id, device_id, event_id, occurred_at, received_at,
			                    channel, operation, verdict, risk_score)
			values ($1, $2, $3, $4, now() - interval '400 days', now() - interval '400 days',
			        'usb', 'write', 'log', 10)`,
			store.NewID(), tenant.ID, device.ID, fmt.Sprintf("old-%d", i)); err != nil {
			t.Fatalf("seed event %d: %v", i, err)
		}
	}

	cutoff := time.Now().Add(-24 * time.Hour)
	const sweepers = 4
	counts, errs := racers(t, sweepers, func(int) (int64, error) {
		var total int64
		// Each sweeper loops until it finds nothing, the way the real one does.
		for {
			n, err := env.DB.PurgeEventsBefore(ctx, tenant.ID, cutoff, 7)
			if err != nil {
				return total, err
			}
			total += n
			if n == 0 {
				return total, nil
			}
		}
	})
	if len(errs) > 0 {
		t.Fatalf("%d sweepers errored, first: %v", len(errs), errs[0])
	}

	var deleted int64
	for _, n := range counts {
		deleted += n
	}
	if deleted != old {
		t.Fatalf("%d sweepers between them deleted %d rows, want %d: a row counted twice "+
			"means the retention report overstates what was removed", sweepers, deleted, old)
	}

	var left int
	if err := conn.QueryRow(ctx,
		`select count(*) from events where tenant_id = $1`, tenant.ID).Scan(&left); err != nil {
		t.Fatalf("count: %v", err)
	}
	if left != 0 {
		t.Fatalf("%d events past their window survived four sweepers", left)
	}
}

// --- The deployment singletons ---------------------------------------------

// Two replicas starting together on a fresh database both find no identity row
// and both try to create one. Exactly one must win, and -- this is the part that
// matters -- the loser must end up with the winner's id rather than its own. A
// deployment whose identity changes depending on which replica restarted last is
// a deployment whose bound licence stops verifying at random.
func TestReplicasStartingTogetherAgreeOnOneDeploymentIdentity(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "hadeploy")
	ctx := context.Background()

	now := time.Now()
	const replicas = 8
	deployments, errs := racers(t, replicas, func(int) (store.Deployment, error) {
		return env.DB.EstablishDeployment(ctx, now)
	})
	if len(errs) > 0 {
		t.Fatalf("%d replicas failed to establish, first: %v", len(errs), errs[0])
	}

	ids := map[uuid.UUID]bool{}
	for _, d := range deployments {
		ids[d.ID] = true
	}
	if len(ids) != 1 {
		t.Fatalf("%d replicas starting together produced %d deployment identities",
			replicas, len(ids))
	}
}

// The clock high-water mark is written with `greatest(...)` rather than a
// comparison in Go, so a replica holding a stale read cannot move it backwards.
// Eight replicas stamping wildly different times must leave the furthest forward.
func TestTheClockHighWaterSurvivesConcurrentStamps(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "haclock")
	ctx := context.Background()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := env.DB.EstablishDeployment(ctx, base); err != nil {
		t.Fatalf("establish: %v", err)
	}

	furthest := base.AddDate(0, 0, 7)
	_, errs := racers(t, 8, func(i int) (time.Time, error) {
		// One replica has the correct clock; the rest are behind by varying
		// amounts, which is what a fleet of VMs after a host migration looks like.
		at := base.AddDate(0, 0, i%7)
		if i == 3 {
			at = furthest
		}
		return env.DB.AdvanceClock(ctx, at)
	})
	if len(errs) > 0 {
		t.Fatalf("advance failed: %v", errs[0])
	}

	final, err := env.DB.AdvanceClock(ctx, base)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !final.Equal(furthest) {
		t.Fatalf("high water is %s, want %s: a stale replica moved it backwards",
			final, furthest)
	}
}

// --- Bundle publishing -----------------------------------------------------

// Bundle versions are monotonic and agents reject a rollback, so two publishes
// claiming one version is not a cosmetic problem: the second bundle would be
// refused by every endpoint that already has the first, and the console would
// show it as published.
func TestConcurrentBundlePublishesGetDistinctVersions(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-bundles")

	key, err := env.DB.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID:  tenant.ID,
		PublicKey: make([]byte, 32),
		// Not a real sealed key; nothing in this test opens it.
		PrivateKey: []byte("sealed"),
	})
	if err != nil {
		t.Fatalf("insert signing key: %v", err)
	}

	const publishers = 8
	bundles, errs := racers(t, publishers, func(i int) (store.Bundle, error) {
		return env.DB.InsertBundleFunc(ctx, tenant.ID, nil, nil, key.ID, 1,
			func(version int64) (payload, signature []byte, err error) {
				return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
			})
	})
	if len(errs) > 0 {
		t.Fatalf("%d publishes failed, first: %v", len(errs), errs[0])
	}

	versions := map[int64]bool{}
	for _, b := range bundles {
		if versions[b.Version] {
			t.Fatalf("two bundles claim version %d; every agent holding the first would "+
				"reject the second as a rollback", b.Version)
		}
		versions[b.Version] = true
	}
	if len(versions) != publishers {
		t.Fatalf("%d publishes produced %d versions", publishers, len(versions))
	}
}

// What `skip locked` actually buys, which the test above does not show.
//
// Mutation testing made that explicit: removing `skip locked` from the sweep
// leaves every row deleted exactly once, because a blocked `for update` re-reads
// the row after the other transaction commits and finds it gone. The
// exactly-once property comes from the DELETE, not from the skip. What the skip
// provides is that a sweeper does not *wait* -- and on a fleet-sized purge, a
// second replica blocked behind the first is a sweep that takes twice as long
// for no benefit, with a transaction held open the whole time.
//
// Tested by holding rows locked deliberately rather than by racing goroutines,
// so the assertion is about whether the statement blocks and not about which
// goroutine the scheduler happened to run.
func TestTheRetentionSweepDoesNotWaitBehindLockedRows(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-skiplocked")

	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "m-1", Hostname: "laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	conn := env.AdminConn(t)
	const rows = 20
	for i := range rows {
		if _, err := conn.Exec(ctx, `
			insert into events (id, tenant_id, device_id, event_id, occurred_at, received_at,
			                    channel, operation, verdict, risk_score)
			values ($1, $2, $3, $4, now() - interval '400 days', now() - interval '400 days',
			        'usb', 'write', 'log', 10)`,
			store.NewID(), tenant.ID, device.ID, fmt.Sprintf("old-%d", i)); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	// A first sweeper, simulated: hold a lock on the five oldest rows and do not
	// commit. This is exactly the state a real sweeper is in mid-batch.
	holder := env.AdminConn(t)
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if _, err := tx.Exec(ctx, `
		select id from events
		where tenant_id = $1 and occurred_at < now()
		order by occurred_at
		limit 5
		for update`, tenant.ID); err != nil {
		t.Fatalf("lock rows: %v", err)
	}

	// A second sweeper must get on with the rows nobody is holding. The deadline
	// is what makes this a test: with `skip locked` it returns in milliseconds,
	// and without it the statement waits on the open transaction above until
	// this context gives up.
	sweep, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	deleted, err := env.DB.PurgeEventsBefore(sweep, tenant.ID, time.Now(), 5)
	if err != nil {
		t.Fatalf("the second sweeper waited behind rows another sweeper holds: %v", err)
	}
	if deleted != 5 {
		t.Fatalf("the second sweeper deleted %d rows, want 5: it should skip the locked "+
			"batch and take the next one", deleted)
	}
}

// --- Rollout promotion ------------------------------------------------------

// The advance is guarded on the ring the caller judged: the row lock orders
// two promoters, but a lock alone still lets a late second replica widen the
// ring its sibling moved to -- its soak evidence was gathered for the ring it
// read, not the one the row now holds. Guarding the advance on that ring
// makes the stale call a refusal instead of a ring skip.

// Stale advance: one transaction advances 0 to 1 and commits; a second that
// judged ring 0 is refused and leaves the row where the first one put it.
func TestStaleRolloutAdvanceIsRefused(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-rollout-stale")

	key, err := env.DB.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID: tenant.ID, PublicKey: make([]byte, 32), PrivateKey: []byte("sealed"),
	})
	if err != nil {
		t.Fatalf("insert signing key: %v", err)
	}
	bundle, err := env.DB.InsertBundleFunc(ctx, tenant.ID, nil, nil, key.ID, 1,
		func(version int64) (payload, signature []byte, err error) {
			return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
		})
	if err != nil {
		t.Fatalf("insert bundle: %v", err)
	}
	rollout, err := env.DB.CreateRollout(ctx, tenant.ID, bundle.ID, false)
	if err != nil {
		t.Fatalf("create rollout: %v", err)
	}

	// The first promoter: judged ring 0, the row holds ring 0, the advance lands.
	if ring, err := env.DB.AdvanceRollout(ctx, tenant.ID, rollout.ID, store.RingInternal, time.Now()); err != nil || ring != store.RingCanary {
		t.Fatalf("first advance: ring=%d err=%v", ring, err)
	}

	// The second promoter read the row before the first committed and judged
	// ring 0. Its advance is stale: the row moved on, and widening on
	// ring-0 evidence would skip ring 1's soak.
	if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, rollout.ID, store.RingInternal, time.Now()); !errors.Is(err, store.ErrStaleRollout) {
		t.Fatalf("stale advance = %v, want ErrStaleRollout", err)
	}
	// A fresh judgment of ring 1 still works: the guard is on the ring, not on
	// who asked.
	if ring, err := env.DB.AdvanceRollout(ctx, tenant.ID, rollout.ID, store.RingCanary, time.Now()); err != nil || ring != store.RingEarly {
		t.Fatalf("advance from ring 1: ring=%d err=%v", ring, err)
	}

	got, err := env.DB.RolloutByID(ctx, tenant.ID, rollout.ID)
	if err != nil {
		t.Fatalf("rollout by id: %v", err)
	}
	if got.Status != "rolling" || got.Ring != store.RingEarly {
		t.Errorf("row after the stale refusal = ring %d status %q, want rolling at ring %d: "+
			"a stale advance must be a no-op, not a skip", got.Ring, got.Status, store.RingEarly)
	}

	// And an advance from a ring the row was never at is refused the same
	// way, whatever direction the error would have moved the row: the guard
	// is on "did you read the ring you claim", not on "is this ring older or
	// newer".
	if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, rollout.ID, store.RingGeneral, time.Now()); !errors.Is(err, store.ErrStaleRollout) {
		t.Fatalf("advance from a never-held ring = %v, want ErrStaleRollout", err)
	}
}

// MaxRing+2 promoters racing one rollout: each re-reads the ring it will
// judge on the next pass, so every successful advance moved exactly one ring
// and every ring on the way through was entered exactly once. Without the
// guard the late promoters widen the rings their siblings just entered, on
// evidence those rings never gathered, and a ring's soak is skipped.
func TestConcurrentRolloutAdvancesReachEveryRingExactlyOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-rollout")

	key, err := env.DB.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID: tenant.ID, PublicKey: make([]byte, 32), PrivateKey: []byte("sealed"),
	})
	if err != nil {
		t.Fatalf("insert signing key: %v", err)
	}
	bundle, err := env.DB.InsertBundleFunc(ctx, tenant.ID, nil, nil, key.ID, 1,
		func(version int64) (payload, signature []byte, err error) {
			return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
		})
	if err != nil {
		t.Fatalf("insert bundle: %v", err)
	}
	rollout, err := env.DB.CreateRollout(ctx, tenant.ID, bundle.ID, false)
	if err != nil {
		t.Fatalf("create rollout: %v", err)
	}

	const attempts = store.MaxRing + 2
	var (
		mu          sync.Mutex
		fromRings   = map[int16]int{}
		failed      []error
		stale       int
	)
	// Each racer loops: read the ring the row holds, judge that ring, and
	// advance from it. The guard makes a success consume that ring as its
	// "from" exactly once, a stale refusal means a sibling widened the ring
	// this pass read (re-judge the new ring), and a not-rolling row means
	// the walk is done.
	start := make(chan struct{})
	var done sync.WaitGroup
	done.Add(attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			defer done.Done()
			<-start
			for {
				cur, err := env.DB.RolloutByID(ctx, tenant.ID, rollout.ID)
				if err != nil {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
					return
				}
				if cur.Status != "rolling" {
					return // someone completed it; the walk is done
				}
				// Judge on the ring the row holds when this pass read it.
				if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, rollout.ID, cur.Ring, time.Now()); err == nil {
					mu.Lock()
					fromRings[cur.Ring]++
					mu.Unlock()
					return // the walk continues on the racers still looping
				} else if errors.Is(err, store.ErrStaleRollout) {
					mu.Lock()
					stale++
					mu.Unlock()
					continue // a sibling moved the row; re-read and re-judge
				} else if errors.Is(err, store.ErrNoRollout) {
					return // the completion landed between the read and the lock
				} else {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
					return
				}
			}
		}()
	}
	close(start)
	done.Wait()
	if len(failed) > 0 {
		t.Fatalf("%d races failed, first: %v", len(failed), failed[0])
	}

	// The walk through the rings happened exactly once: each ring was the
	// `from` of one successful advance, including MaxRing, which completes
	// the rollout in its place of advancing further.
	for ring := int16(0); ring <= store.MaxRing; ring++ {
		if n := fromRings[ring]; n != 1 {
			t.Errorf("the advance from ring %d succeeded %d times, want exactly once: "+
				"each ring must be widened by exactly one judgment of it", ring, n)
		}
	}
	// The refusal itself is asserted where it is deterministic, in
	// TestStaleRolloutAdvanceIsRefused; here the invariant is the walk: no
	// ring was widened twice and none was skipped, however the races landed.
	rollouts, err := env.DB.ListRollouts(ctx, tenant.ID, 1)
	if err != nil {
		t.Fatalf("list rollouts: %v", err)
	}
	if len(rollouts) != 1 {
		t.Fatalf("got %d rollouts, want 1", len(rollouts))
	}
	if rollouts[0].Status != "complete" {
		t.Errorf("status = %q, want complete after the concurrent walk", rollouts[0].Status)
	}
	if rollouts[0].Ring != store.MaxRing {
		t.Errorf("final ring = %d, want %d: a skipped ring left the rollout short of the "+
			"general one, or an overshot one past it", rollouts[0].Ring, store.MaxRing)
	}
}

// --- Agent-update promotion --------------------------------------------------

// The same guard, on the agent-update table: two replicas each deciding a
// ring soaked, one of them scheduled late.
func newAgentUpdateForAdvance(t *testing.T, env *storetest.Env, tenant store.Tenant) store.AgentUpdateRollout {
	t.Helper()
	zero := 0
	u, err := env.DB.CreateAgentUpdate(t.Context(), store.AgentUpdateRollout{
		TenantID: tenant.ID, Version: "1.3.0", Ring: store.RingInternal, Status: "rolling",
		Speed: "standard", AutoPromote: true, SoakSeconds: &zero,
		Descriptor: []byte("{}"), Signature: []byte("sig"),
	}, nil)
	if err != nil {
		t.Fatalf("create agent update: %v", err)
	}
	return u
}

// A stale advance is refused and leaves the row where the first promoter put
// it, so a second replica's soak evidence for a ring it no longer holds
// cannot skip the ring now in place.
func TestStaleAgentUpdateAdvanceIsRefused(t *testing.T) {
	env := storetest.Start(t)
	tenant := newTenant(t, "alpha-agentupdate-stale")
	u := newAgentUpdateForAdvance(t, env, tenant)

	// First promoter: judged ring 0, the row holds 0, the advance lands.
	if ring, err := env.DB.AdvanceAgentUpdate(t.Context(), tenant.ID, u.ID, store.RingInternal, time.Now()); err != nil || ring != store.RingCanary {
		t.Fatalf("first advance: ring=%d err=%v", ring, err)
	}

	// Second promoter read the row before the first committed and judged ring 0.
	if _, err := env.DB.AdvanceAgentUpdate(t.Context(), tenant.ID, u.ID, store.RingInternal, time.Now()); !errors.Is(err, store.ErrStaleAgentUpdate) {
		t.Fatalf("stale advance = %v, want ErrStaleAgentUpdate", err)
	}

	// A fresh judgment of ring 1 still works: the guard is on the ring, not
	// on who asked.
	if ring, err := env.DB.AdvanceAgentUpdate(t.Context(), tenant.ID, u.ID, store.RingCanary, time.Now()); err != nil || ring != store.RingEarly {
		t.Fatalf("advance from ring 1: ring=%d err=%v", ring, err)
	}

	got, err := env.DB.AgentUpdateByID(t.Context(), tenant.ID, u.ID)
	if err != nil {
		t.Fatalf("agent update by id: %v", err)
	}
	if got.Status != "rolling" || got.Ring != store.RingEarly {
		t.Errorf("row after the stale refusal = ring %d status %q, want rolling at ring %d: "+
			"a stale advance must be a no-op, not a skip", got.Ring, got.Status, store.RingEarly)
	}
}

// MaxRing+2 racers on one agent update, each judging the ring the row holds
// when it reads it: every ring on the walk is widened by exactly one advance,
// and the update lands complete at the general ring.
func TestConcurrentAgentUpdateAdvancesReachEveryRingExactlyOnce(t *testing.T) {
	env := storetest.Start(t)
	tenant := newTenant(t, "alpha-agentupdate")
	u := newAgentUpdateForAdvance(t, env, tenant)

	const attempts = store.MaxRing + 2
	var (
		mu        sync.Mutex
		fromRings = map[int16]int{}
		failed    []error
	)
	start := make(chan struct{})
	var done sync.WaitGroup
	done.Add(attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			defer done.Done()
			<-start
			for {
				cur, err := env.DB.AgentUpdateByID(t.Context(), tenant.ID, u.ID)
				if err != nil {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
					return
				}
				if cur.Status != "rolling" {
					return
				}
				if _, err := env.DB.AdvanceAgentUpdate(t.Context(), tenant.ID, u.ID, cur.Ring, time.Now()); err == nil {
					mu.Lock()
					fromRings[cur.Ring]++
					mu.Unlock()
					return
				} else if errors.Is(err, store.ErrStaleAgentUpdate) {
					continue // a sibling moved the row; re-read and re-judge
				} else if errors.Is(err, store.ErrNoAgentUpdate) {
					return // the completion landed between the read and the lock
				} else {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
					return
				}
			}
		}()
	}
	close(start)
	done.Wait()
	if len(failed) > 0 {
		t.Fatalf("%d races failed, first: %v", len(failed), failed[0])
	}

	for ring := int16(0); ring <= store.MaxRing; ring++ {
		if n := fromRings[ring]; n != 1 {
			t.Errorf("the advance from ring %d succeeded %d times, want exactly once: "+
				"each ring must be widened by exactly one judgment of it", ring, n)
		}
	}

	got, err := env.DB.AgentUpdateByID(t.Context(), tenant.ID, u.ID)
	if err != nil {
		t.Fatalf("agent update by id: %v", err)
	}
	if got.Status != "complete" {
		t.Errorf("status = %q, want complete after the concurrent walk", got.Status)
	}
	if got.Ring != store.MaxRing {
		t.Errorf("final ring = %d, want %d: a skipped ring left the update short of the "+
			"general one, or an overshot one past it", got.Ring, store.MaxRing)
	}
}

// --- Quarantine sweep --------------------------------------------------------

// QuarantineStaleDevicesReturning has no explicit lock -- it is a plain UPDATE guarded
// by `where quarantined_at is null`, and the property under test is that this
// is enough: under READ COMMITTED, a second sweeper blocked on a row another
// sweeper is updating re-evaluates that WHERE clause once the first commits,
// finds `quarantined_at` no longer null, and skips it. Eight sweepers racing
// over the same stale fleet must quarantine each device exactly once, not
// once per sweeper that happened to see it while it was still null.
//
// An isolated database, not the shared one every other test in this file
// uses: the sweep is deliberately system-scoped, across every tenant, the
// same as the real production worker -- so counting "devices quarantined"
// against the shared database would also count whatever every other test
// package left lying around, the same reason the deployment-identity tests
// above need a database of their own.
func TestConcurrentQuarantineSweepsQuarantineEachDeviceOnce(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "haquarantine")
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-quarantine")

	const devices = 10
	for i := range devices {
		if _, err := env.DB.EnrollDevice(ctx, store.Device{
			TenantID: tenant.ID, MachineID: fmt.Sprintf("m-%d", i),
			Hostname: fmt.Sprintf("laptop-%d", i), OS: "windows",
		}); err != nil {
			t.Fatalf("enroll device %d: %v", i, err)
		}
	}

	// In the future, so every device just enrolled reads as unseen since
	// before it -- the sweep does not care whether "unseen" means never
	// reported or reported and gone quiet, and this test only needs one of
	// those shapes.
	cutoff := time.Now().Add(time.Hour)

	const sweepers = 8
	counts, errs := racers(t, sweepers, func(int) (int64, error) {
		flagged, err := env.DB.QuarantineStaleDevicesReturning(ctx, cutoff, "no heartbeat in 60 days")
		return int64(len(flagged)), err
	})
	if len(errs) > 0 {
		t.Fatalf("%d sweeps failed, first: %v", len(errs), errs[0])
	}

	var total int64
	for _, n := range counts {
		total += n
	}
	if total != devices {
		t.Fatalf("%d sweepers between them quarantined %d devices, want %d: a device counted "+
			"twice means the quarantine report overstates what changed", sweepers, total, devices)
	}

	quarantined, err := env.DB.ListQuarantinedDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list quarantined: %v", err)
	}
	if len(quarantined) != devices {
		t.Fatalf("%d devices quarantined, want %d", len(quarantined), devices)
	}
}

// --- Login rate limiting ----------------------------------------------------

// A security property, the same shape as the enrollment-token cap above: the
// limit is what makes the throttle real rather than decorative, so a burst of
// concurrent guesses against one key must not slip past it by racing the same
// window. The upsert's own row serialises them the same way a use-capped
// token's UPDATE does; there is no separate lock to get wrong.
func TestConcurrentLoginAttemptsAgainstOneKeyAreCountedExactlyOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	key := "login-race:" + uuid.NewString()
	now := time.Now()

	const attempts = 24
	counts, errs := racers(t, attempts, func(int) (int, error) {
		return env.DB.RecordLoginAttempt(ctx, key, time.Minute, now)
	})
	if len(errs) > 0 {
		t.Fatalf("%d attempts failed, first: %v", len(errs), errs[0])
	}

	// Every returned count is distinct -- if the row lock ever let two racers
	// read the same prior count, two attempts would both report the same
	// number and one increment would be lost, letting a caller past a limit
	// set at that number.
	seen := map[int]bool{}
	for _, c := range counts {
		if seen[c] {
			t.Fatalf("count %d was returned more than once across %d concurrent attempts on one "+
				"key; a lost update here is a rate limit a burst of guesses can slip past", c, attempts)
		}
		seen[c] = true
	}
	if len(seen) != attempts {
		t.Fatalf("%d distinct counts across %d concurrent attempts, want %d", len(seen), attempts, attempts)
	}
	for c := 1; c <= attempts; c++ {
		if !seen[c] {
			t.Fatalf("count %d was never returned; the sequence 1..%d has a gap", c, attempts)
		}
	}
}

// TestConcurrentIngestVolumeAgainstOneTenantIsCountedExactlyOnce is
// TestConcurrentLoginAttemptsAgainstOneKeyAreCountedExactlyOnce's sibling for
// the per-tenant ingest rate limit: several batches landing on one tenant's
// bucket at the same instant, from more than one replica, must all be
// counted -- the row lock recordRateLimitUsage takes is what stops two
// concurrent batches from both reading the same prior total and losing one
// batch's volume between them, the same property that keeps the login
// throttle from being a limit a burst of guesses can slip past.
func TestConcurrentIngestVolumeAgainstOneTenantIsCountedExactlyOnce(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenant := env.NewTenant(t, "ingest-race-"+uuid.NewString())
	now := time.Now()

	const batches = 24
	const eventsPerBatch = 7
	counts, errs := racers(t, batches, func(int) (int, error) {
		return env.DB.RecordIngestVolume(ctx, tenant.ID, time.Minute, now, eventsPerBatch)
	})
	if len(errs) > 0 {
		t.Fatalf("%d batches failed, first: %v", len(errs), errs[0])
	}

	// Every returned running total is a distinct multiple of eventsPerBatch.
	// If the row lock ever let two racers read the same prior total, two
	// batches would report the same running count and one batch's events
	// would be missing from the tenant's tally -- exactly the gap that would
	// let a noisy tenant slip under a limit sized for what it actually sent.
	seen := map[int]bool{}
	for _, c := range counts {
		if c%eventsPerBatch != 0 {
			t.Fatalf("running total %d is not a multiple of %d; a partial update landed", c, eventsPerBatch)
		}
		if seen[c] {
			t.Fatalf("running total %d was returned more than once across %d concurrent batches; "+
				"a lost update here undercounts a noisy tenant's actual volume", c, batches)
		}
		seen[c] = true
	}
	if len(seen) != batches {
		t.Fatalf("%d distinct running totals across %d concurrent batches, want %d", len(seen), batches, batches)
	}
	for i := 1; i <= batches; i++ {
		want := i * eventsPerBatch
		if !seen[want] {
			t.Fatalf("running total %d was never returned; the sequence has a gap", want)
		}
	}
}

// --- Remote approvals -------------------------------------------------------

// TestConcurrentApprovalFilingsForOneKeyCollapseToOneRequest: a device
// retrying an unanswered approve-gated prompt every few seconds, from more
// than one connection or more than one replica handling it, must file at
// most one row for an approver to see -- not one per retry racing the
// partial unique index that is supposed to prevent exactly that.
func TestConcurrentApprovalFilingsForOneKeyCollapseToOneRequest(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenant := env.NewTenant(t, "approval-race-"+uuid.NewString())
	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "APPROVAL-RACE-1", Hostname: "race-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	dedupeKey := "race-content"

	const attempts = 24
	ids, errs := racers(t, attempts, func(int) (uuid.UUID, error) {
		req, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
			dedupeKey, "ai_prompt", "alice", "message")
		return req.ID, err
	})
	if len(errs) > 0 {
		t.Fatalf("%d filings failed, first: %v", len(errs), errs[0])
	}

	first := ids[0]
	for _, id := range ids {
		if id != first {
			t.Fatalf("%d concurrent filings of the same content produced more than one request id; "+
				"the dedupe index let a retry storm through as separate rows", attempts)
		}
	}

	pending, err := env.DB.ListPendingApprovals(ctx, tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("%d rows pending after %d concurrent filings of one key, want exactly 1",
			len(pending), attempts)
	}
}

// --- Email one-time codes ---------------------------------------------------

// TestVerifyOTPAttemptsAreCountedExactlyOnceUnderConcurrentGuesses: several
// wrong guesses against one issued code, fired at once, must all be counted
// -- the row lock VerifyOTP takes with `for update` is what stops two
// concurrent attempts from both reading the same prior count and losing one
// increment between them, the same property TestConcurrentLoginAttempts...
// proves for the login throttle's counter.
//
// This is also where the very first version of VerifyOTP got it wrong in a
// way no non-concurrent test caught: the attempts increment was written
// inside InTenant's callback, which returned ErrOTPInvalid for a wrong guess
// -- and InTenant rolls the whole transaction back on any non-nil return,
// discarding the increment along with it. Every call reported the correct
// per-call verdict; nothing was ever actually counted. Fixed by carrying the
// verdict out in a variable and only turning it into an error after the
// transaction commits -- see VerifyOTP's own comment.
func TestVerifyOTPAttemptsAreCountedExactlyOnceUnderConcurrentGuesses(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenant := env.NewTenant(t, "otp-race-"+uuid.NewString())
	user, err := env.DB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "race@bank.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	now := time.Now()
	rightHash := sha256.Sum256([]byte("123456"))
	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, rightHash[:], now); err != nil {
		t.Fatalf("create otp: %v", err)
	}

	// More racers than the attempt budget, so this also proves the cap holds
	// under contention and not just serially.
	const guesses = store.MaxOTPAttempts + 3
	wrongHash := sha256.Sum256([]byte("000000"))
	errs, allErrs := racers(t, guesses, func(int) (error, error) {
		return env.DB.VerifyOTP(ctx, tenant.ID, user.ID, wrongHash[:], now), nil
	})
	if len(allErrs) > 0 {
		t.Fatalf("%d calls failed outright, first: %v", len(allErrs), allErrs[0])
	}
	for _, e := range errs {
		if !errors.Is(e, store.ErrOTPInvalid) {
			t.Fatalf("a wrong guess returned %v, want ErrOTPInvalid", e)
		}
	}

	conn := env.AdminConn(t)
	var attempts int
	var consumedAt *time.Time
	if err := conn.QueryRow(ctx,
		`select attempts, consumed_at from login_otps where tenant_id = $1 and user_id = $2`,
		tenant.ID, user.ID,
	).Scan(&attempts, &consumedAt); err != nil {
		t.Fatal(err)
	}
	if attempts != store.MaxOTPAttempts {
		t.Fatalf("stored attempts = %d after %d concurrent wrong guesses, want exactly %d -- "+
			"a lost update here means the attempt cap does not actually bound guessing",
			attempts, guesses, store.MaxOTPAttempts)
	}
	if consumedAt == nil {
		t.Fatal("the code was not marked consumed once the attempt budget was exhausted")
	}

	// The correct code, now that the budget is spent, must still be refused.
	if err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, rightHash[:], now); !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("the correct code verified after the attempt budget was exhausted by concurrent guesses: %v", err)
	}
}

// --- SIEM delivery ---------------------------------------------------------

// Exactly one replica drains a destination at a time.
//
// Delivery is at-least-once and a SIEM deduplicates, so a second copy is not a
// catastrophe -- but two replicas reading from one cursor and both sending is
// not "at least once", it is doubling the volume on a collector the customer
// pays for by ingest rate, and it is doing it silently.
//
// A lease rather than an advisory lock, because the critical section contains a
// network write to the customer's collector, and holding a database connection
// open across that is how one hung collector takes out the pool.
func TestOnlyOneReplicaLeasesASIEMDestination(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-siem-lease")

	dest, err := env.DB.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: tenant.ID, Name: "soc-feed", Kind: "webhook",
		URL: "https://soc.alpha.example/ingest", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create destination: %v", err)
	}

	const replicas = 8
	type lease struct {
		holder string
		got    bool
	}
	results, errs := racers(t, replicas, func(i int) (lease, error) {
		holder := fmt.Sprintf("replica-%d", i)
		ok, _, _, err := env.DB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, holder, time.Minute)
		return lease{holder, ok}, err
	})
	if len(errs) > 0 {
		t.Fatalf("%d lease attempts errored, first: %v", len(errs), errs[0])
	}

	held := 0
	for _, r := range results {
		if r.got {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("%d of %d replicas believe they hold the lease; every one of them would "+
			"drain the same cursor and send the customer's collector a duplicate copy",
			held, replicas)
	}
}

// The holder can re-take its own lease. Without that, a forwarder with more to
// send than one TTL allows would lose the destination to itself mid-drain.
func TestTheLeaseHolderCanRenewItsOwnLease(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "alpha-siem-renew")

	dest, err := env.DB.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: tenant.ID, Name: "soc-feed", Kind: "webhook",
		URL: "https://soc.alpha.example/ingest", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create destination: %v", err)
	}

	for range 3 {
		ok, _, _, err := env.DB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-a", time.Minute)
		if err != nil {
			t.Fatalf("lease: %v", err)
		}
		if !ok {
			t.Fatal("the holder lost its own lease to itself")
		}
	}

	// And nobody else gets it while it is held.
	ok, _, _, err := env.DB.LeaseSIEMDestination(ctx, tenant.ID, dest.ID, "replica-b", time.Minute)
	if err != nil {
		t.Fatalf("lease: %v", err)
	}
	if ok {
		t.Fatal("a second replica took a lease that was still held")
	}
}

// A service-account token can be revoked from more than one console tab, or
// by an automated rotation racing a manual "something looks wrong, kill it"
// click. Exactly one of those calls should be the one that actually revoked
// the token; every other must find nothing left to revoke, the same
// `revoked_at is null` guard RevokeEnrollmentToken and RevokeSession both
// rely on. Without it, every racing caller would report success -- which
// would not make the token any less revoked, but would make "who actually
// revoked it" impossible to attribute in the audit log, and would mask a
// genuine double-rotation (two operators independently deciding to replace
// the same credential, neither aware of the other).
func TestConcurrentServiceAccountTokenRevokesAgreeOnExactlyOneWinner(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := newTenant(t, "sa-revoke-race")

	sa, err := env.DB.CreateServiceAccount(ctx, tenant.ID, "ci-bot@service.internal", "CI bot", "analyst")
	if err != nil {
		t.Fatalf("create service account: %v", err)
	}
	_, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	saved, err := env.DB.CreateServiceAccountToken(ctx, tenant.ID, sa.ID, hash, "ci", now.Add(time.Hour), nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	const racersN = 8
	_, errs := racers(t, racersN, func(int) (struct{}, error) {
		return struct{}{}, env.DB.RevokeServiceAccountToken(ctx, tenant.ID, saved.ID, now)
	})

	notFound := 0
	for _, err := range errs {
		if errors.Is(err, pgx.ErrNoRows) {
			notFound++
			continue
		}
		t.Fatalf("unexpected error: %v", err)
	}
	won := racersN - notFound
	if won != 1 {
		t.Fatalf("%d of %d concurrent revokes report having won, want exactly 1", won, racersN)
	}
}
