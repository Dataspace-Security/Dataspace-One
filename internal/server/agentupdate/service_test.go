package agentupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

func TestJudgeIgnoresDevicesAPackageManagerUpdates(t *testing.T) {
	// Three healthy on the version, forty that report "managed": a ring of
	// deb and rpm installs passes on the devices that took the version.
	if ok, why := Judge(store.AgentRingHealth{Devices: 43, OnVersion: 3, Managed: 40}); !ok {
		t.Fatalf("judged unhealthy: %s", why)
	}
	// The same forty reporting "failed" is a bad release.
	if ok, _ := Judge(store.AgentRingHealth{Devices: 43, OnVersion: 3, Failed: 40}); ok {
		t.Fatal("forty failures passed the health check")
	}
}

// A ring whose decision engine is saturated fails open the same way a ring
// full of timeouts does: protection is off on every endpoint that took the
// version. Overloads hold the promotion just like timeouts (0370), and a
// ring with no overload figure reports clean on that axis.
func TestJudgeHoldsARingWhoseEngineIsSaturated(t *testing.T) {
	// 10 overloads across 3 devices is 3.33 per device, over the 2.0 limit.
	if ok, why := Judge(store.AgentRingHealth{Devices: 3, OnVersion: 3, VerdictOverloads: 10}); ok {
		t.Fatal("a saturated decision engine passed the health check")
	} else if !strings.Contains(why, "overload") {
		t.Fatalf("held for the wrong reason: %s", why)
	}
	// 3 overloads across 3 devices is at the limit, not over it.
	if ok, why := Judge(store.AgentRingHealth{Devices: 3, OnVersion: 3, VerdictOverloads: 3}); !ok {
		t.Fatalf("a ring at the overload limit was held: %s", why)
	}
}

// A mixed fleet: Windows machines that update themselves, and Linux machines
// installed from the deb whose package manager updates them. The update
// widens on the Windows evidence; had the Linux machines tried the swap and
// failed, as they did before they reported "managed", it would have halted.
func TestAMixedFleetsUpdateIsNotHaltedByPackageInstalls(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	now := time.Now().UTC()

	run := func(linuxState string) Assessment {
		t.Helper()
		tenant := env.NewTenant(t, "agent-update-mixed-"+linuxState)
		device := func(name, os, version, state string) {
			d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: name,
				Hostname: name + ".bank.example", OS: os})
			if err != nil {
				t.Fatal(err)
			}
			if err := env.DB.PinDeviceRing(ctx, tenant.ID, d.ID, store.RingInternal); err != nil {
				t.Fatal(err)
			}
			if _, _, err := env.DB.AgentUpdateCheckIn(ctx, tenant.ID, d.ID, store.AgentUpdateReport{
				Version: version, State: state, Target: "1.2.0", At: now}); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 4 {
			device(fmt.Sprintf("win-%d", i), "windows", "1.2.0", "updated")
		}
		for i := range 6 {
			device(fmt.Sprintf("deb-%d", i), "linux", "1.1.0", linuxState)
		}
		zero := 0
		u, err := env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
			TenantID: tenant.ID, Version: "1.2.0", Ring: store.RingInternal, Status: "rolling",
			Speed: "emergency", AutoPromote: true, SoakSeconds: &zero,
			Descriptor: []byte("{}"), Signature: []byte("sig"),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := New(env.DB, nil, nil, func() time.Time { return now.Add(time.Minute) }).Assess(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	if a := run("managed"); a.Unhealthy || !a.Promote || a.Health.Managed != 6 {
		t.Errorf("with package installs reporting managed: %+v", a)
	} else if !strings.Contains(a.Reason, "package manager") {
		t.Errorf("reason %q does not say the package manager updates the rest", a.Reason)
	}
	if a := run("failed"); !a.Unhealthy {
		t.Errorf("six failures out of ten did not halt the update: %+v", a)
	}
}

type edSigner struct{ priv ed25519.PrivateKey }

func (s edSigner) SignAgentUpdate(_ context.Context, _ uuid.UUID, payload []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, payload), nil
}

// release lays out one agent release the way agent-dist holds it.
func release(t *testing.T, dir, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const name = "dssone-agent-linux-amd64"
	body := []byte("binary " + version)
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"),
		[]byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Every start and rollback the server signs carries the next number in the
// tenant's sequence, inside the signature; the offer a device gets is the
// highest-numbered one; and an agent that has taken the rollback refuses the
// start it rolled back from when that is replayed to it.
func TestStartsAndRollbacksAreSignedWithIncreasingSequenceNumbers(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-seq")
	dist := t.TempDir()
	release(t, dist, "1.3.0")
	release(t, filepath.Join(dist, "older"), "1.2.0")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(env.DB, NewCatalog(dist), edSigner{priv}, nil)

	first, err := svc.Start(ctx, tenant.ID, "1.2.0", "emergency", nil)
	if err != nil {
		t.Fatal(err)
	}
	// 1.2.0 reaches every ring, so 1.3.0 has a version to roll back to.
	for ring := first.Ring; ring <= store.MaxRing; ring++ {
		if _, err := env.DB.AdvanceAgentUpdate(ctx, tenant.ID, first.ID, ring, time.Now()); err != nil {
			t.Fatalf("advance from ring %d: %v", ring, err)
		}
	}
	second, err := svc.Start(ctx, tenant.ID, "1.3.0", "emergency", nil)
	if err != nil {
		t.Fatal(err)
	}
	back, err := svc.Rollback(ctx, tenant.ID, second.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !(0 < first.Seq && first.Seq < second.Seq && second.Seq < back.Seq) {
		t.Fatalf("sequence not increasing: start %d, start %d, rollback %d", first.Seq, second.Seq, back.Seq)
	}

	// The number is the one signed, and the stored row says the same.
	const file = "dssone-agent-linux-amd64"
	for _, u := range []store.AgentUpdateRollout{first, second, back} {
		o, err := selfupdate.VerifyOffer(protocol.AgentUpdate{Version: u.Version, Rollback: u.Rollback,
			Descriptor: u.Descriptor, Signature: u.Signature}, pub, file)
		if err != nil {
			t.Fatalf("%s: %v", u.Version, err)
		}
		if o.Seq != u.Seq {
			t.Errorf("%s: signed seq %d, row seq %d", u.Version, o.Seq, u.Seq)
		}
		stored, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
		if err != nil || stored.Seq != u.Seq {
			t.Errorf("%s: stored seq %d (%v), want %d", u.Version, stored.Seq, err, u.Seq)
		}
	}
	offered, err := env.DB.AgentUpdateTargetForRing(ctx, tenant.ID, store.MaxRing)
	if err != nil || offered.ID != back.ID {
		t.Fatalf("offered %+v (%v), want the rollback", offered, err)
	}

	// An agent that took the rollback refuses the start it rolled back from.
	o, err := selfupdate.VerifyOffer(protocol.AgentUpdate{Version: second.Version, Descriptor: second.Descriptor,
		Signature: second.Signature}, pub, file)
	if err != nil {
		t.Fatal(err)
	}
	d := selfupdate.Decide(o, selfupdate.Env{Running: "1.2.0", Supervised: true,
		State: selfupdate.State{HighestSeq: back.Seq}})
	if d.Action != selfupdate.Refuse {
		t.Fatalf("replayed start %d after rollback %d: %v (%s)", second.Seq, back.Seq, d.Action, d.Reason)
	}
}

// The reporting floor: a soaked ring widens on its own only once two or more
// of its devices have checked in running the version since the update entered
// the ring. None, or one, and it waits for a manual promote.
func TestTheReportingFloorDecidesWhetherARingWidensOnItsOwn(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	for _, c := range []struct {
		name      string
		reporting int
		promote   bool
	}{
		{"no devices", 0, false},
		{"one reporting device", 1, false},
		{"two reporting devices", 2, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := env.NewTenant(t, "agent-update-floor-"+strings.ReplaceAll(c.name, " ", "-"))
			soak := int(Soak / time.Second)
			u, err := env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
				TenantID: tenant.ID, Version: "1.2.0", Ring: store.RingInternal, Status: "rolling",
				Speed: "standard", AutoPromote: true, SoakSeconds: &soak,
				Descriptor: []byte("{}"), Signature: []byte("sig"),
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for i := range c.reporting {
				pilotOnVersion(t, env, tenant.ID, fmt.Sprintf("pilot-%d", i), u.RingEnteredAt.Add(time.Minute))
			}
			now := u.RingEnteredAt.Add(Soak + time.Minute)
			svc := New(env.DB, nil, nil, func() time.Time { return now })
			a, err := svc.Promote(ctx, u)
			if err != nil {
				t.Fatal(err)
			}
			if a.Promote != c.promote || a.AwaitingDevices == c.promote || a.Unhealthy {
				t.Fatalf("promote %v awaiting devices %v unhealthy %v (%s), want promote %v",
					a.Promote, a.AwaitingDevices, a.Unhealthy, a.Reason, c.promote)
			}
			if a.Health.Reporting != c.reporting {
				t.Errorf("reporting = %d, want %d", a.Health.Reporting, c.reporting)
			}
			after, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := int16(store.RingInternal)
			if c.promote {
				want = store.RingCanary
			}
			if after.Status != "rolling" || after.Ring != want {
				t.Errorf("update is %s at ring %d, want rolling at %d", after.Status, after.Ring, want)
			}

			if !c.promote {
				// The manual path: a person promotes it, with no force.
				_, ring, err := svc.PromoteByHand(ctx, tenant.ID, u.ID, false)
				if err != nil || ring != store.RingCanary {
					t.Fatalf("promote by hand = ring %d, %v; want canary", ring, err)
				}
			}

			// A device that lands in the pilot ring after the update left it is
			// still offered the version.
			late, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "late",
				Hostname: "late.bank.example", OS: "windows"})
			if err != nil {
				t.Fatal(err)
			}
			if err := env.DB.PinDeviceRing(ctx, tenant.ID, late.ID, store.RingInternal); err != nil {
				t.Fatal(err)
			}
			offer, ok, err := env.DB.AgentUpdateCheckIn(ctx, tenant.ID, late.ID, store.AgentUpdateReport{Version: "1.1.0", At: now})
			if err != nil || !ok || offer.Version != "1.2.0" {
				t.Fatalf("late pilot device offered %q (ok %v, %v), want 1.2.0", offer.Version, ok, err)
			}
		})
	}
}

// A device that last checked in before the update entered its ring has told
// us nothing about the ring's soak, even if it reports the version.
func TestAReportBeforeTheRingWasEnteredDoesNotCount(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-floor-stale")
	soak := int(Soak / time.Second)
	u, err := env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
		TenantID: tenant.ID, Version: "1.2.0", Ring: store.RingInternal, Status: "rolling",
		Speed: "standard", AutoPromote: true, SoakSeconds: &soak,
		Descriptor: []byte("{}"), Signature: []byte("sig"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pilotOnVersion(t, env, tenant.ID, "fresh", u.RingEnteredAt.Add(time.Minute))
	pilotOnVersion(t, env, tenant.ID, "stale", u.RingEnteredAt.Add(-time.Hour))
	now := u.RingEnteredAt.Add(Soak + time.Minute)
	a, err := New(env.DB, nil, nil, func() time.Time { return now }).Assess(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if a.Promote || !a.AwaitingDevices || a.Health.Reporting != 1 {
		t.Fatalf("promote %v awaiting %v reporting %d (%s)", a.Promote, a.AwaitingDevices, a.Health.Reporting, a.Reason)
	}
}

// pilotOnVersion enrolls a pilot-ring device that heartbeats at `at` running
// agent 1.2.0.
func pilotOnVersion(t *testing.T, env *storetest.Env, tenantID uuid.UUID, name string, at time.Time) {
	t.Helper()
	ctx := context.Background()
	d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenantID, MachineID: name,
		Hostname: name + ".bank.example", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PinDeviceRing(ctx, tenantID, d.ID, store.RingInternal); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.Heartbeat(ctx, tenantID, d.ID, at, 0, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.DB.AgentUpdateCheckIn(ctx, tenantID, d.ID, store.AgentUpdateReport{
		Version: "1.2.0", State: "updated", Target: "1.2.0", At: at}); err != nil {
		t.Fatal(err)
	}
}

// ringOnVersion enrolls a device pinned to ring that heartbeats at `at`
// running agent 1.2.0.
func ringOnVersion(t *testing.T, env *storetest.Env, tenantID uuid.UUID, name string, ring int16, at time.Time) {
	t.Helper()
	ctx := context.Background()
	d, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenantID, MachineID: name,
		Hostname: name + ".bank.example", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PinDeviceRing(ctx, tenantID, d.ID, ring); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.Heartbeat(ctx, tenantID, d.ID, at, 0, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.DB.AgentUpdateCheckIn(ctx, tenantID, d.ID, store.AgentUpdateReport{
		Version: "1.2.0", State: "updated", Target: "1.2.0", At: at}); err != nil {
		t.Fatal(err)
	}
}

// updateAt starts a standard 1.2.0 update already at ring.
func updateAt(t *testing.T, env *storetest.Env, tenantID uuid.UUID, ring int16) store.AgentUpdateRollout {
	t.Helper()
	soak := int(Soak / time.Second)
	u, err := env.DB.CreateAgentUpdate(context.Background(), store.AgentUpdateRollout{
		TenantID: tenantID, Version: "1.2.0", Ring: ring, Status: "rolling",
		Speed: "standard", AutoPromote: true, SoakSeconds: &soak,
		Descriptor: []byte("{}"), Signature: []byte("sig"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A ring after the pilot with no devices is skipped at once, and the skip is
// in the audit log naming the ring and the update.
func TestAnEmptyLaterRingIsSkippedAndAudited(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-skip")
	u := updateAt(t, env, tenant.ID, store.RingCanary)
	ringOnVersion(t, env, tenant.ID, "early-1", store.RingEarly, u.RingEnteredAt)
	now := u.RingEnteredAt.Add(time.Minute) // well inside the soak
	svc := New(env.DB, nil, nil, func() time.Time { return now })
	a, err := svc.Promote(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || !a.Skipped || a.AwaitingDevices {
		t.Fatalf("an empty canary ring: %+v", a)
	}
	after, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
	if err != nil || after.Ring != store.RingEarly {
		t.Fatalf("update at ring %d (%v), want early", after.Ring, err)
	}
	rows, err := env.DB.ListAuditEntries(ctx, tenant.ID, store.AuditFilter{Action: "agent_update.ring_skipped"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("agent_update.ring_skipped rows = %d (%v), want 1", len(rows), err)
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["reason"] != rollout.SkippedNoDevices || detail["ring_name"] != rollout.RingName(store.RingCanary) ||
		detail["rollout_id"] != u.ID.String() || detail["version"] != "1.2.0" {
		t.Errorf("audit detail = %v", detail)
	}
}

// A one-device ring after the pilot widens once its one device reports.
func TestAOneDeviceLaterRingAdvancesOnOneReport(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-one-device")
	u := updateAt(t, env, tenant.ID, store.RingCanary)
	ringOnVersion(t, env, tenant.ID, "canary-1", store.RingCanary, u.RingEnteredAt.Add(time.Minute))
	now := u.RingEnteredAt.Add(Soak + time.Minute)
	a, err := New(env.DB, nil, nil, func() time.Time { return now }).Promote(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Promote || a.AwaitingDevices || a.ReportingNeeded != 1 {
		t.Fatalf("one reporting device in a one-device ring: %+v", a)
	}
	after, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
	if err != nil || after.Ring != store.RingEarly {
		t.Fatalf("update at ring %d (%v), want early", after.Ring, err)
	}
}

// The pilot ring is unchanged: one device, even reporting, is not enough.
func TestAOneDevicePilotRingStillWaits(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-one-pilot")
	u := updateAt(t, env, tenant.ID, store.RingInternal)
	ringOnVersion(t, env, tenant.ID, "pilot-1", store.RingInternal, u.RingEnteredAt.Add(time.Minute))
	now := u.RingEnteredAt.Add(Soak + time.Minute)
	a, err := New(env.DB, nil, nil, func() time.Time { return now }).Promote(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if a.Promote || !a.AwaitingDevices || a.Skipped || a.ReportingNeeded != rollout.MinReportingForAutoPromote {
		t.Fatalf("a one-device pilot ring: %+v", a)
	}
}

// Promote through every remaining ring: canary to general in one action,
// refused at the pilot, and stopped by a freeze at the ring it holds.
func TestPromoteThroughRings(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()

	tenant := env.NewTenant(t, "agent-update-walk")
	svc := New(env.DB, nil, nil, nil)
	pilot := updateAt(t, env, tenant.ID, store.RingInternal)
	if _, _, err := svc.PromoteThroughRings(ctx, tenant.ID, pilot.ID); !errors.Is(err, rollout.ErrPilotNotPassed) {
		t.Fatalf("at the pilot ring: %v", err)
	}
	u := updateAt(t, env, tenant.ID, store.RingCanary)
	walk, _, err := svc.PromoteThroughRings(ctx, tenant.ID, u.ID)
	if err != nil || walk.Stopped || walk.Ring != store.MaxRing || len(walk.Steps) != store.MaxRing-store.RingCanary {
		t.Fatalf("walk = %+v, %v", walk, err)
	}
	if after, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID); err != nil || after.Ring != store.MaxRing || after.Status != "rolling" {
		t.Fatalf("update = %s at %d (%v), want rolling at general", after.Status, after.Ring, err)
	}
}

func TestPromoteThroughRingsStopsAtAFrozenRing(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-walk-frozen")
	u := updateAt(t, env, tenant.ID, store.RingEarly)
	until := time.Now().Add(48 * time.Hour)
	w := store.DefaultRolloutWindow()
	w.FreezeUntil, w.FreezeReason = &until, "quarter-end close"
	if err := env.DB.SetRolloutWindow(ctx, tenant.ID, w, nil); err != nil {
		t.Fatal(err)
	}
	walk, _, err := New(env.DB, nil, nil, nil).PromoteThroughRings(ctx, tenant.ID, u.ID)
	if !errors.Is(err, rollout.ErrWalkBlocked) || !walk.Frozen || len(walk.Steps) != 0 ||
		!strings.Contains(walk.StopReason, rollout.RingName(store.RingEarly)) {
		t.Fatalf("walk during a freeze = %+v, %v", walk, err)
	}
	if after, err := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID); err != nil || after.Ring != store.RingEarly {
		t.Fatalf("update at ring %d (%v), want still at early", after.Ring, err)
	}
}
