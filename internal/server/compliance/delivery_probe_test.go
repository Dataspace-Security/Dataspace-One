package compliance

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The delivery probe, against a real database.
//
// It exists because fleet_reporting answered "Are the endpoints actually
// reporting?" from last_seen_at and nothing else. A device whose spool has
// overflowed heartbeats every thirty seconds while discarding the events it
// recorded -- so that probe said satisfied, and satisfied ISO 27001 A.8.16 and
// the DPDP logging rule with it, for a fleet that was losing its own record.
//
// The same shape as the enforcement overclaim before it: a probe knowing one
// thing and being read as evidence of another. The fix is the same too -- narrow
// the original claim to what it measures, and make the other claim checkable.

func deliveryFixture(t *testing.T) (*store.DB, store.Tenant, *fleetDelivery) {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "deliveryprobe")
	return env.DB, env.NewTenant(t, "alpha-deliveryprobe"), &fleetDelivery{env.DB}
}

// seedDelivery enrols a device and heartbeats the given spool state.
func seedDelivery(t *testing.T, db *store.DB, tenant store.Tenant, name string, dropped, queued int) {
	t.Helper()
	ctx := context.Background()
	d, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, time.Now(), 1,
		store.DeviceHealth{EventsDropped: dropped, SpoolDepth: queued}); err != nil {
		t.Fatalf("heartbeat %s: %v", name, err)
	}
}

// The finding this probe exists for: a fleet that is checking in and losing data.
func TestTheProbeReportsAFleetThatIsLosingEvents(t *testing.T) {
	db, tenant, probe := deliveryFixture(t)
	seedDelivery(t, db, tenant, "healthy", 0, 0)
	seedDelivery(t, db, tenant, "lossy-1", 1200, 0)
	seedDelivery(t, db, tenant, "lossy-2", 84, 0)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap: three devices are checking in and two of "+
			"them have destroyed part of the record", got.Status)
	}
	if got.Detail["losing"] != 2 {
		t.Errorf("losing = %v, want 2", got.Detail["losing"])
	}
	if got.Detail["dropped"] != int64(1284) {
		t.Errorf("dropped = %v, want 1284", got.Detail["dropped"])
	}
	// The operator has the count and needs the machines, worst first.
	names, _ := got.Detail["losing_names"].([]string)
	if len(names) != 2 || names[0] != "lossy-1" {
		t.Errorf("losing_names = %v, want the two machines with the worst first", names)
	}
	if !strings.Contains(got.Summary, "cannot be recovered") {
		t.Errorf("the summary does not say the events are gone: %q", got.Summary)
	}
}

// One lost event is a gap. Every other fleet probe has a tolerance band because
// a fleet of any size has a machine being rebuilt; a band here would be a
// statement about how much of a bank's record it is acceptable to destroy.
func TestASingleLostEventIsAGap(t *testing.T) {
	db, tenant, probe := deliveryFixture(t)
	for i := 0; i < 50; i++ {
		seedDelivery(t, db, tenant, "healthy-"+string(rune('a'+i%26))+string(rune('a'+i/26)), 0, 0)
	}
	seedDelivery(t, db, tenant, "lossy", 1, 0)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap: one event in fifty-one devices is still an "+
			"event that no longer exists", got.Status)
	}
}

// Queued is not lost. Those events are still on disk and drain when the uplink
// returns, so reporting them as a gap would cry wolf at every laptop on a plane
// -- and the probe would stop being read.
func TestQueuedEventsAreReportedWithoutFailingTheControl(t *testing.T) {
	db, tenant, probe := deliveryFixture(t)
	seedDelivery(t, db, tenant, "offline", 0, 4000)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied: a full spool is not a lost one", got.Status)
	}
	if got.Detail["queued"] != int64(4000) {
		t.Errorf("queued = %v, want 4000", got.Detail["queued"])
	}
	if !strings.Contains(got.Summary, "queued") {
		t.Errorf("the summary does not mention the backlog: %q", got.Summary)
	}
}

func TestAFleetThatHasLostNothingIsSatisfied(t *testing.T) {
	db, tenant, probe := deliveryFixture(t)
	seedDelivery(t, db, tenant, "healthy-1", 0, 0)
	seedDelivery(t, db, tenant, "healthy-2", 0, 0)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied", got.Status)
	}
}

// A tenant with no devices records nothing, which is not the same as recording
// everything. Matching what fleet_reporting already does for the same case.
func TestAnEmptyFleetIsAGapRatherThanPerfect(t *testing.T) {
	_, tenant, probe := deliveryFixture(t)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap: no devices means no record, not a clean one",
			got.Status)
	}
}

// Retired machines are excluded, as everywhere else. A laptop that was retired
// after losing events would otherwise hold the control open for ever, with no
// action available to close it.
// Seeded with a live lossy machine as well as the retired one, so both the
// count and the name list are exercised. The first version retired the only
// device, which left the count at zero for the wrong reason and let a mutation
// dropping the retired filter from the name query survive.
func TestARetiredDeviceDoesNotHoldTheControlOpen(t *testing.T) {
	db, tenant, probe := deliveryFixture(t)
	ctx := context.Background()
	seedDelivery(t, db, tenant, "still-here", 5, 0)
	seedDelivery(t, db, tenant, "gone", 900, 0)

	devices, err := db.ListDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var retired bool
	for _, d := range devices {
		if d.Hostname != "gone" {
			continue
		}
		if _, err := db.RetireDevice(ctx, tenant.ID, d.ID, "stolen", nil); err != nil {
			t.Fatalf("retire: %v", err)
		}
		retired = true
	}
	if !retired {
		t.Fatal("the device to retire was not found")
	}

	got, err := probe.Run(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Detail["losing"] != 1 {
		t.Errorf("losing = %v, want 1: the retired machine is still counted",
			got.Detail["losing"])
	}
	if got.Detail["dropped"] != int64(5) {
		t.Errorf("dropped = %v, want 5: the retired machine's losses are still totalled",
			got.Detail["dropped"])
	}
	names, _ := got.Detail["losing_names"].([]string)
	if len(names) != 1 || names[0] != "still-here" {
		t.Errorf("losing_names = %v, want only the live machine — a retired laptop "+
			"would otherwise be top of the list an operator is told to go and fix", names)
	}
}

// fleet_reporting must not quietly grow back into the claim this probe took
// over. Its question is the sentence an auditor reads beside the result.
func TestFleetReportingClaimsOnlyThatDevicesCheckIn(t *testing.T) {
	p := &fleetReporting{}
	q := strings.ToLower(p.Question())
	if strings.Contains(q, "reporting") {
		t.Errorf("fleet_reporting asks %q, which reads as a claim about the events "+
			"arriving. It measures last_seen_at; fleet_delivery measures the rest.",
			p.Question())
	}
	if !strings.Contains(q, "checking in") {
		t.Errorf("fleet_reporting asks %q, which no longer says what it measures",
			p.Question())
	}
}

// --- SIEM backlog ---------------------------------------------------------
//
// siem_forwarding knew one failure mode: a destination with last_error set.
// Those are the loud ones and the console already shows them. The quiet failure
// is a feed delivering successfully every pass and more slowly than events
// arrive -- falling further behind for weeks, nothing erroring, the SOC
// investigating last month while the control reads satisfied.

type siemEnv struct {
	env    *storetest.Env
	db     *store.DB
	tenant store.Tenant
	probe  *siemForwarding
}

func siemFixture(t *testing.T) *siemEnv {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "siembacklog")
	return &siemEnv{
		env: env, db: env.DB,
		tenant: env.NewTenant(t, "alpha-siembacklog"),
		probe:  &siemForwarding{env.DB},
	}
}

// seed creates an enabled destination and backdates its cursor.
//
// Backdated with an admin connection because there is no product path that sets
// a cursor to an arbitrary time -- the forwarder only ever advances it to where
// it actually delivered. Simulating weeks of falling behind any other way would
// mean running the forwarder against a deliberately slow sink for weeks.
func (f *siemEnv) seed(t *testing.T, name string, behind time.Duration) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.db.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: f.tenant.ID, Name: name, Kind: "webhook",
		URL: "https://soc.example/ingest", Enabled: true,
	}, nil); err != nil {
		t.Fatalf("put %s: %v", name, err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update siem_destinations set cursor_at = now() - $2::interval
		 where tenant_id = $1 and name = $3`,
		f.tenant.ID, behind.String(), name); err != nil {
		t.Fatalf("backdate %s: %v", name, err)
	}
}

func TestAFeedFallingBehindWithoutErrorsIsAGap(t *testing.T) {
	f := siemFixture(t)
	f.seed(t, "soc-primary", 6*time.Hour)

	got, err := f.probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap: the feed has no error and is six hours "+
			"behind, so the SOC is watching this morning's events tonight", got.Status)
	}
	if !strings.Contains(got.Summary, "without error") {
		t.Errorf("the summary does not distinguish this from a failing feed: %q", got.Summary)
	}
	names, _ := got.Detail["behind_names"].([]string)
	if len(names) != 1 || !strings.Contains(names[0], "soc-primary") {
		t.Errorf("behind_names = %v, want the lagging destination named", names)
	}
}

// A healthy feed sits under a minute behind by design -- the forwarder reads
// only up to now()-30s so in-flight ingest transactions land first. That margin
// must not read as a backlog.
func TestTheForwardersOwnSafetyMarginIsNotABacklog(t *testing.T) {
	f := siemFixture(t)
	f.seed(t, "soc-primary", 45*time.Second)

	got, err := f.probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied: 45 seconds is the design, not a "+
			"failure (%s)", got.Status, got.Summary)
	}
	if got.Detail["behind_seconds"] == nil {
		t.Error("the measured backlog is not reported even when it is healthy")
	}
}

// The threshold is a threshold, not a suggestion.
func TestTheBacklogLimitIsWhereTheControlTurns(t *testing.T) {
	for name, tc := range map[string]struct {
		behind time.Duration
		want   Status
	}{
		"just inside":  {SIEMBacklogLimit - time.Minute, StatusSatisfied},
		"just outside": {SIEMBacklogLimit + time.Minute, StatusGap},
	} {
		t.Run(name, func(t *testing.T) {
			f := siemFixture(t)
			f.seed(t, "soc-primary", tc.behind)

			got, err := f.probe.Run(context.Background(), f.tenant.ID)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if got.Status != tc.want {
				t.Fatalf("%s the limit: status = %q, want %q (%s)",
					name, got.Status, tc.want, got.Summary)
			}
		})
	}
}

// An erroring destination is still reported as erroring rather than as a
// backlog. The two need different actions: one is a broken receiver, the other
// is a feed that cannot keep up.
func TestAnErroringFeedIsStillReportedAsFailing(t *testing.T) {
	f := siemFixture(t)
	ctx := context.Background()
	f.seed(t, "soc-primary", 6*time.Hour)

	dests, err := f.db.ListSIEMDestinations(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if err := f.db.RecordSIEMFailure(ctx, f.tenant.ID, dests[0].ID, "connection refused"); err != nil {
		t.Fatalf("record failure: %v", err)
	}

	got, err := f.probe.Run(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap", got.Status)
	}
	if !strings.Contains(got.Summary, "failing to deliver") {
		t.Errorf("a broken receiver was reported as a backlog: %q", got.Summary)
	}
}

// --- Transport ------------------------------------------------------------
//
// `-insecure` is a development flag that enrollment persists, so one hurried
// pilot leaves an endpoint skipping certificate verification for ever. A release
// build refuses it and a development build warns every start, but neither is
// visible from the control plane -- and an operator should not have to read
// config.json on five hundred machines.

func transportFixture(t *testing.T) (*store.DB, store.Tenant, *transportVerified) {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "transportprobe")
	return env.DB, env.NewTenant(t, "alpha-transportprobe"), &transportVerified{env.DB}
}

func seedTransport(t *testing.T, db *store.DB, tenant store.Tenant, name string, insecure bool) {
	t.Helper()
	ctx := context.Background()
	d, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, time.Now(), 1,
		store.DeviceHealth{InsecureTransport: insecure}); err != nil {
		t.Fatalf("heartbeat %s: %v", name, err)
	}
}

func TestTheProbeReportsEndpointsThatAreNotVerifyingUs(t *testing.T) {
	db, tenant, probe := transportFixture(t)
	seedTransport(t, db, tenant, "verifying", false)
	seedTransport(t, db, tenant, "pilot-laptop", true)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap", got.Status)
	}
	if got.Detail["insecure"] != 1 {
		t.Errorf("insecure = %v, want 1", got.Detail["insecure"])
	}
	names, _ := got.Detail["insecure_names"].([]string)
	if len(names) != 1 || names[0] != "pilot-laptop" {
		t.Errorf("insecure_names = %v, want the one machine", names)
	}
	// The summary has to say what it costs, or it reads as a configuration nit.
	if !strings.Contains(got.Summary, "disable enforcement") {
		t.Errorf("the summary does not say what an unverified endpoint exposes: %q",
			got.Summary)
	}
}

// One is a gap. There is no share of a bank's fleet that may skip verifying who
// it reports to.
func TestASingleUnverifyingEndpointIsAGap(t *testing.T) {
	db, tenant, probe := transportFixture(t)
	for i := 0; i < 30; i++ {
		seedTransport(t, db, tenant, "ok-"+string(rune('a'+i)), false)
	}
	seedTransport(t, db, tenant, "one-bad", true)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status = %q, want gap", got.Status)
	}
}

// Unlike fleet_delivery, this gap closes: the condition is correctable, not a
// loss already taken. A probe that could never return to satisfied would be one
// an operator stops acting on.
func TestTheGapClearsOnceTheEndpointIsFixed(t *testing.T) {
	db, tenant, probe := transportFixture(t)
	ctx := context.Background()
	seedTransport(t, db, tenant, "pilot-laptop", true)

	devices, err := db.ListDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Heartbeat(ctx, tenant.ID, devices[0].ID, time.Now(), 1,
		store.DeviceHealth{InsecureTransport: false}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	got, err := probe.Run(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied after the endpoint was re-enrolled "+
			"properly: a gap that cannot be closed is one people stop acting on",
			got.Status)
	}
}

func TestAFleetThatAllVerifiesIsSatisfied(t *testing.T) {
	db, tenant, probe := transportFixture(t)
	seedTransport(t, db, tenant, "a", false)
	seedTransport(t, db, tenant, "b", false)

	got, err := probe.Run(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied", got.Status)
	}
}

// Retired machines are excluded, as everywhere else: a laptop retired while
// insecure would otherwise hold the control open with no action available.
func TestARetiredUnverifyingDeviceDoesNotHoldTheControlOpen(t *testing.T) {
	db, tenant, probe := transportFixture(t)
	ctx := context.Background()
	seedTransport(t, db, tenant, "still-here", false)
	seedTransport(t, db, tenant, "gone", true)

	devices, err := db.ListDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.Hostname != "gone" {
			continue
		}
		if _, err := db.RetireDevice(ctx, tenant.ID, d.ID, "stolen", nil); err != nil {
			t.Fatalf("retire: %v", err)
		}
	}

	got, err := probe.Run(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status = %q, want satisfied: a retired machine is still counted",
			got.Status)
	}
	if got.Detail["devices"] != 1 {
		t.Errorf("devices = %v, want 1", got.Detail["devices"])
	}
}
