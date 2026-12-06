package maintenance

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The deployment-wide fleet gauges, against a real database.
//
// The control plane has counted events the endpoints *discarded* since the
// spool work -- dssone_endpoint_events_dropped_total -- and published nothing at
// all about what they are still holding. Those are different questions.
// Dropped is data that is gone; by the time the counter moves, the only thing
// left to do is explain it. Queued is data that still exists on a disk, and it
// rises first.
//
// Per device, the console has shown both since the spool work. Deployment-wide,
// where the operator of a multi-tenant service watches from, there was no series
// to alert on at all. This file is the proof the numbers are right and that they
// mean what the metric names say.

type fleetEnv struct {
	env *storetest.Env
	db  *store.DB
	reg *metrics.Registry
	log *slog.Logger
}

func fleetFixture(t *testing.T) *fleetEnv {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "fleetgauges")
	return &fleetEnv{
		env: env, db: env.DB,
		reg: metrics.New(),
		log: slog.New(slog.DiscardHandler),
	}
}

func (f *fleetEnv) publish() { publishFleetGauges(context.Background(), f.db, f.log, f.reg) }

// device enrols a machine in a tenant and heartbeats it with a spool depth.
func (f *fleetEnv) device(t *testing.T, tenant store.Tenant, name string, spool int, seen time.Time) store.Device {
	t.Helper()
	ctx := context.Background()
	d, err := f.db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := f.db.Heartbeat(ctx, tenant.ID, d.ID, seen, 0,
		store.DeviceHealth{SpoolDepth: spool}); err != nil {
		t.Fatalf("heartbeat %s: %v", name, err)
	}
	return d
}

// value pulls one unlabelled gauge out of the rendered scrape. Reading the
// exposition rather than the registry's internals is deliberate: what an
// operator alerts on is the text, and a series that renders wrong is wrong
// however right the number in memory was.
func (f *fleetEnv) value(t *testing.T, name string) float64 {
	t.Helper()
	out := f.reg.Render()
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != name {
			continue
		}
		v, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			t.Fatalf("%s rendered %q, which is not a number", name, fields[1])
		}
		return v
	}
	t.Fatalf("%s is not in the scrape:\n%s", name, out)
	return 0
}

func (f *fleetEnv) absent(t *testing.T, name string) {
	t.Helper()
	for line := range strings.SplitSeq(f.reg.Render(), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == name {
			t.Fatalf("%s is in the scrape as %s, and should not be there at all",
				name, fields[1])
		}
	}
}

// --- Spool depth ------------------------------------------------------------

// The number the series exists for, summed across tenants, because the operator
// of the deployment has no tenant in mind.
func TestTheSpoolGaugesSumWhatEveryEndpointIsHolding(t *testing.T) {
	f := fleetFixture(t)
	now := time.Now()
	alpha := f.env.NewTenant(t, "alpha-fleetgauges")
	beta := f.env.NewTenant(t, "beta-fleetgauges")

	f.device(t, alpha, "laptop-1", 40, now)
	f.device(t, alpha, "laptop-2", 0, now)
	f.device(t, beta, "laptop-3", 900, now)

	f.publish()

	if got := f.value(t, metrics.FleetDevices); got != 3 {
		t.Errorf("%s = %v, want 3 across both tenants", metrics.FleetDevices, got)
	}
	if got := f.value(t, metrics.SpoolEvents); got != 940 {
		t.Errorf("%s = %v, want 940", metrics.SpoolEvents, got)
	}
	if got := f.value(t, metrics.SpoolEventsMax); got != 900 {
		t.Errorf("%s = %v, want 900: the sum cannot separate one laptop that spent a "+
			"fortnight offline from a site that lost egress, which is what the max "+
			"is for", metrics.SpoolEventsMax, got)
	}
}

// A healthy fleet publishes zeros rather than nothing. An absent series and a
// healthy one are indistinguishable to most alerting rules, and this package's
// metrics have been bitten by that before.
func TestAHealthyFleetStillPublishesEverySeries(t *testing.T) {
	f := fleetFixture(t)
	f.device(t, f.env.NewTenant(t, "alpha-fleetgauges"), "laptop-1", 0, time.Now())

	f.publish()

	for _, name := range []string{
		metrics.SpoolEvents, metrics.SpoolEventsMax,
		metrics.SIEMBacklogSeconds, metrics.SIEMDestinations,
	} {
		if got := f.value(t, name); got != 0 {
			t.Errorf("%s = %v, want 0", name, got)
		}
	}
	if got := f.value(t, metrics.FleetDevices); got != 1 {
		t.Errorf("%s = %v, want 1", metrics.FleetDevices, got)
	}
}

// The design decision this file most needs to hold: a machine nobody has heard
// from in sixty days is not counted as holding anything.
//
// Its last reported depth is a reading from sixty days ago. Counting it pins the
// gauge at a number that can never come down, and a gauge that cannot return to
// zero is one an operator stops reading. The events it discarded are still
// counted -- by DeliveryState, which deliberately does not exclude quarantined
// devices, because a loss that happened stays true however long ago it was.
func TestAQuarantinedEndpointIsNotCountedAsHoldingAnything(t *testing.T) {
	f := fleetFixture(t)
	ctx := context.Background()
	now := time.Now()
	tenant := f.env.NewTenant(t, "alpha-fleetgauges")

	f.device(t, tenant, "in-contact", 40, now)
	f.device(t, tenant, "silent-since-may", 5000, now.Add(-90*24*time.Hour))

	// The production path, not a hand-written UPDATE: the sweep is what puts a
	// device in this state, and Heartbeat clears quarantine, so the order here
	// is the order that actually happens.
	if _, err := f.db.QuarantineStaleDevicesReturning(ctx, now.Add(-StaleAfter), QuarantineReason); err != nil {
		t.Fatalf("quarantine sweep: %v", err)
	}

	f.publish()

	if got := f.value(t, metrics.SpoolEvents); got != 40 {
		t.Errorf("%s = %v, want 40: a device silent for ninety days would pin this at "+
			"5040 forever, and nobody can act on it", metrics.SpoolEvents, got)
	}
	if got := f.value(t, metrics.SpoolEventsMax); got != 40 {
		t.Errorf("%s = %v, want 40", metrics.SpoolEventsMax, got)
	}
	if got := f.value(t, metrics.FleetDevices); got != 1 {
		t.Errorf("%s = %v, want 1: the denominator has to be the same population as "+
			"the numerator or the ratio is meaningless", metrics.FleetDevices, got)
	}
}

// And a retired machine is gone, not quiet.
func TestARetiredEndpointIsNotCounted(t *testing.T) {
	f := fleetFixture(t)
	ctx := context.Background()
	tenant := f.env.NewTenant(t, "alpha-fleetgauges")

	f.device(t, tenant, "in-service", 40, time.Now())
	gone := f.device(t, tenant, "decommissioned", 700, time.Now())
	if _, err := f.db.RetireDevice(ctx, tenant.ID, gone.ID, "returned to IT", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	f.publish()

	if got := f.value(t, metrics.SpoolEvents); got != 40 {
		t.Errorf("%s = %v, want 40", metrics.SpoolEvents, got)
	}
	if got := f.value(t, metrics.FleetDevices); got != 1 {
		t.Errorf("%s = %v, want 1", metrics.FleetDevices, got)
	}
}

// --- SIEM backlog -----------------------------------------------------------

// The worst cursor across every tenant, because one feed falling behind is the
// deployment's problem whoever owns it.
func TestTheBacklogIsTheOldestCursorAcrossEveryTenant(t *testing.T) {
	f := fleetFixture(t)
	now := time.Now()
	alpha := f.env.NewTenant(t, "alpha-fleetgauges")
	beta := f.env.NewTenant(t, "beta-fleetgauges")

	current := f.destination(t, alpha, "alpha-splunk")
	behind := f.destination(t, beta, "beta-qradar")

	f.advance(t, alpha, current.ID, now.Add(-30*time.Second))
	f.advance(t, beta, behind.ID, now.Add(-2*time.Hour))

	f.publish()

	if got := f.value(t, metrics.SIEMDestinations); got != 2 {
		t.Errorf("%s = %v, want 2", metrics.SIEMDestinations, got)
	}
	got := f.value(t, metrics.SIEMBacklogSeconds)
	if got < 7100 || got > 7300 {
		t.Errorf("%s = %v, want about 7200: the worst feed is two hours behind and a "+
			"healthy one alongside it must not average that away",
			metrics.SIEMBacklogSeconds, got)
	}
}

// The reason the destination count is published at all.
//
// No feeds configured and every feed current both report a backlog of zero
// seconds. Only the count tells them apart, and the difference is "this tenant
// is not forwarding to their SOC at all" against "forwarding is keeping up".
func TestZeroSecondsMeansSomethingDifferentWithNoDestinations(t *testing.T) {
	f := fleetFixture(t)
	f.env.NewTenant(t, "alpha-fleetgauges")

	f.publish()

	if got := f.value(t, metrics.SIEMBacklogSeconds); got != 0 {
		t.Errorf("%s = %v, want 0", metrics.SIEMBacklogSeconds, got)
	}
	if got := f.value(t, metrics.SIEMDestinations); got != 0 {
		t.Fatalf("%s = %v, want 0 -- without this, a deployment forwarding nowhere "+
			"reads exactly like one that is keeping up", metrics.SIEMDestinations, got)
	}
}

// A disabled destination is not a backlog. It was turned off on purpose, and its
// cursor stops moving the moment it is.
func TestADisabledDestinationIsNotABacklog(t *testing.T) {
	f := fleetFixture(t)
	tenant := f.env.NewTenant(t, "alpha-fleetgauges")

	off := f.destination(t, tenant, "retired-splunk")
	f.advance(t, tenant, off.ID, time.Now().Add(-30*24*time.Hour))
	f.disable(t, tenant, "retired-splunk")

	f.publish()

	if got := f.value(t, metrics.SIEMDestinations); got != 0 {
		t.Errorf("%s = %v, want 0", metrics.SIEMDestinations, got)
	}
	if got := f.value(t, metrics.SIEMBacklogSeconds); got != 0 {
		t.Errorf("%s = %v, want 0: a destination switched off a month ago is not a feed "+
			"falling behind, and an alarm nobody can clear is one people learn to "+
			"dismiss", metrics.SIEMBacklogSeconds, got)
	}
}

// A cursor ahead of now() is the clock moving, not a feed that delivered the
// future.
//
// Reachable rather than theoretical: the forwarder advances the cursor to the
// timestamp of the last event it sent, and that timestamp comes off an endpoint
// whose clock we do not control. One laptop an hour fast is enough. Unclamped
// this publishes a negative number of seconds, which every threshold rule reads
// as healthy and every dashboard draws below the axis.
func TestACursorInTheFutureReportsNoBacklogRatherThanANegativeOne(t *testing.T) {
	f := fleetFixture(t)
	tenant := f.env.NewTenant(t, "alpha-fleetgauges")

	skewed := f.destination(t, tenant, "fast-clock")
	f.advance(t, tenant, skewed.ID, time.Now().Add(time.Hour))

	f.publish()

	if got := f.value(t, metrics.SIEMBacklogSeconds); got != 0 {
		t.Errorf("%s = %v, want 0", metrics.SIEMBacklogSeconds, got)
	}
}

// --- Failure ----------------------------------------------------------------

// The most consequential property here, and the easiest to get wrong.
//
// When the query fails, no gauge is written. Publishing zero because the
// database did not answer would report an idle, healthy fleet at exactly the
// moment the control plane has stopped being able to see one -- and a monitoring
// system that reports "fine" when it is broken is worse than no monitoring,
// because somebody is relying on it.
func TestAFailedQueryDoesNotReportAHealthyFleet(t *testing.T) {
	f := fleetFixture(t)
	tenant := f.env.NewTenant(t, "alpha-fleetgauges")
	f.device(t, tenant, "laptop-1", 1200, time.Now())

	f.publish()
	if got := f.value(t, metrics.SpoolEvents); got != 1200 {
		t.Fatalf("%s = %v, want 1200 before the failure", metrics.SpoolEvents, got)
	}

	// A cancelled context is what a database that has gone away looks like from
	// here: the query returns an error and nothing else changes.
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	publishFleetGauges(dead, f.db, f.log, f.reg)

	if got := f.value(t, metrics.SpoolEvents); got != 1200 {
		t.Errorf("%s = %v, want the previous 1200 held: a zero here is a scrape saying "+
			"the fleet is holding nothing, published because we could not find out",
			metrics.SpoolEvents, got)
	}
	if got := workerErrors(t, f.reg, "fleet_spool"); got != 1 {
		t.Errorf(`dssone_worker_errors_total{worker="fleet_spool"} = %v, want 1 -- the `+
			`failure has to be visible somewhere, and this is the series that `+
			`should be alerted on for it`, got)
	}
	if got := workerErrors(t, f.reg, "fleet_siem"); got != 1 {
		t.Errorf(`dssone_worker_errors_total{worker="fleet_siem"} = %v, want 1: the `+
			`second query is not skipped because the first failed`, got)
	}
}

// A failure on the very first pass publishes nothing at all, rather than zeros.
// Absent is the honest reading when the control plane has never managed to look.
func TestAFailureOnTheFirstPassPublishesNothing(t *testing.T) {
	f := fleetFixture(t)

	dead, cancel := context.WithCancel(context.Background())
	cancel()
	publishFleetGauges(dead, f.db, f.log, f.reg)

	for _, name := range []string{
		metrics.FleetDevices, metrics.SpoolEvents, metrics.SpoolEventsMax,
		metrics.SIEMBacklogSeconds, metrics.SIEMDestinations,
	} {
		f.absent(t, name)
	}
}

// --- The loop ---------------------------------------------------------------

// Published once before the first tick. A restart otherwise leaves every one of
// these series missing for a minute.
func TestTheGaugesArePublishedBeforeTheFirstTick(t *testing.T) {
	f := fleetFixture(t)
	f.device(t, f.env.NewTenant(t, "alpha-fleetgauges"), "laptop-1", 77, time.Now())

	// Cancelled as soon as the first publish has happened, which is far inside
	// GaugeInterval -- so anything in the scrape got there before a tick.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunFleetGauges(ctx, f.db, f.log, f.reg)
		close(done)
	}()

	deadline := time.After(10 * time.Second)
	for {
		if strings.Contains(f.reg.Render(), metrics.SpoolEvents+" 77") {
			break
		}
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("%s was not published within ten seconds, and the tick interval "+
				"is %s", metrics.SpoolEvents, GaugeInterval)
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	cancel()
	<-done
}

// --- Helpers ----------------------------------------------------------------

func (f *fleetEnv) destination(t *testing.T, tenant store.Tenant, name string) store.SIEMDestination {
	t.Helper()
	d, err := f.db.PutSIEMDestination(context.Background(), store.SIEMDestination{
		TenantID: tenant.ID, Name: name, Kind: "webhook",
		URL: "https://siem.example.invalid/services/collector", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("put destination %s: %v", name, err)
	}
	return d
}

// advance moves a destination's cursor back in time, which is what a feed
// falling behind looks like: the forwarder sets the cursor to the timestamp of
// the last event it managed to send.
func (f *fleetEnv) advance(t *testing.T, tenant store.Tenant, id uuid.UUID, at time.Time) {
	t.Helper()
	ctx := context.Background()
	const holder = "fleet-test"
	if ok, _, _, err := f.db.LeaseSIEMDestination(ctx, tenant.ID, id, holder, time.Minute); err != nil || !ok {
		t.Fatalf("lease: ok=%v err=%v", ok, err)
	}
	if err := f.db.AdvanceSIEMCursor(ctx, tenant.ID, id, at, store.NewID(), 1, holder); err != nil {
		t.Fatalf("advance cursor: %v", err)
	}
}

func (f *fleetEnv) disable(t *testing.T, tenant store.Tenant, name string) {
	t.Helper()
	if _, err := f.db.PutSIEMDestination(context.Background(), store.SIEMDestination{
		TenantID: tenant.ID, Name: name, Kind: "webhook",
		URL: "https://siem.example.invalid/services/collector", Enabled: false,
	}, nil); err != nil {
		t.Fatalf("disable destination: %v", err)
	}
}

func workerErrors(t *testing.T, reg *metrics.Registry, worker string) float64 {
	t.Helper()
	want := metrics.WorkerErrors + `{worker="` + worker + `"}`
	for line := range strings.SplitSeq(reg.Render(), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == want {
			v, err := strconv.ParseFloat(fields[1], 64)
			if err != nil {
				t.Fatalf("%s rendered %q", want, fields[1])
			}
			return v
		}
	}
	return 0
}
