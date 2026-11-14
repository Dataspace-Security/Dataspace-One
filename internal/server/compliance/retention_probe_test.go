package compliance

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The retention probe, against a real database.
//
// It is the only probe with a behavioural test, and the reason is that it is
// the independent check on the retention sweep. The sweep believes it deleted;
// this looks at what is on disk. A worker that never started, or a batch that
// errors on every pass, is invisible to anything that asks "is retention
// configured" and shows up here as data past its ceiling -- so if this probe is
// wrong, the failure mode it exists to catch goes unreported.

type probeFixture struct {
	env    *storetest.Env
	tenant store.Tenant
	device store.Device
	probe  *retentionBounded
}

func newProbeFixture(t *testing.T) *probeFixture {
	t.Helper()
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "alpha")
	device, err := env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: tenant.ID, MachineID: "PROBE-1",
		Hostname: "probe.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return &probeFixture{
		env: env, tenant: tenant, device: device,
		probe: &retentionBounded{db: env.DB},
	}
}

func (f *probeFixture) ingest(t *testing.T, id string, age time.Duration, evidence []byte) {
	t.Helper()
	_, err := f.env.DB.IngestEvent(context.Background(), f.tenant.ID, store.IncomingEvent{
		EventID: id, DeviceID: f.device.ID, OccurredAt: time.Now().Add(-age),
		Channel: "usb", Operation: "write", Verdict: "block",
		Matches:  json.RawMessage(`{"aadhaar":{"count":1}}`),
		Evidence: evidence,
	}, nil)
	if err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
}

func (f *probeFixture) run(t *testing.T) Finding {
	t.Helper()
	got, err := f.probe.Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	return got
}

func TestProbeSaysNothingIsHeldWhenNothingIs(t *testing.T) {
	f := newProbeFixture(t)
	got := f.run(t)

	if got.Status != StatusSatisfied {
		t.Errorf("status %q on an empty tenant, want satisfied", got.Status)
	}
	// Not "0 days old". An empty tenant and a tenant whose oldest row is fresh
	// are different sentences, and on this page the difference matters.
	if got.Summary != "nothing subject to retention is stored yet" {
		t.Errorf("summary %q", got.Summary)
	}
}

func TestProbeIsSatisfiedInsideTheWindow(t *testing.T) {
	f := newProbeFixture(t)
	f.ingest(t, "recent", 10*24*time.Hour, nil)

	got := f.run(t)
	if got.Status != StatusSatisfied {
		t.Fatalf("status %q: %s", got.Status, got.Summary)
	}
	// A class the tenant holds none of must not appear as "0/90 days", which
	// reads as "we hold some and it is fresh".
	if strings.Contains(got.Summary, "evidence") {
		t.Errorf("summary mentions evidence the tenant does not hold: %q", got.Summary)
	}
	if !strings.Contains(got.Summary, "events") {
		t.Errorf("summary does not mention the class that is held: %q", got.Summary)
	}
}

func TestProbeFlagsDataPastItsWindow(t *testing.T) {
	f := newProbeFixture(t)
	// Past the 400-day default and past the grace period on top of it. The sweep
	// is not running here, so this is what a broken worker looks like.
	f.ingest(t, "ancient", 500*24*time.Hour, nil)

	got := f.run(t)
	if got.Status != StatusGap {
		t.Fatalf("status %q, want gap: %s", got.Status, got.Summary)
	}
	if !strings.Contains(got.Summary, "events") {
		t.Errorf("the gap does not name the class: %q", got.Summary)
	}
}

func TestProbeGivesTheSweepTimeToDrain(t *testing.T) {
	f := newProbeFixture(t)
	// One day past the window. The sweep runs six-hourly in capped batches, so a
	// tenant that has just shortened its window is legitimately over the line for
	// a while; flagging that would sit amber through every normal drain and
	// teach the reader to ignore the control.
	f.ingest(t, "just-over", 401*24*time.Hour, nil)

	if got := f.run(t); got.Status != StatusSatisfied {
		t.Fatalf("a day past the window was flagged immediately: %q", got.Summary)
	}

	// Well past the grace period is a different matter: that is the sweep not
	// running rather than running late.
	f.ingest(t, "long-over", 420*24*time.Hour, nil)
	if got := f.run(t); got.Status != StatusGap {
		t.Fatalf("data %d days past the grace period was not flagged: %q",
			20-int(RetentionGrace.Hours()/24), got.Summary)
	}
}

func TestProbeUsesTheTenantsOwnWindow(t *testing.T) {
	f := newProbeFixture(t)
	ctx := context.Background()

	// Comfortably inside the 400-day default, so a probe reading a hardcoded
	// ceiling -- which is what this one did before -- reports satisfied.
	f.ingest(t, "sixty-days", 60*24*time.Hour, nil)
	if got := f.run(t); got.Status != StatusSatisfied {
		t.Fatalf("60 days was flagged against the 400-day default: %q", got.Summary)
	}

	if _, err := f.env.DB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: f.tenant.ID, EventDays: 30, EvidenceDays: 30, IncidentDays: 365,
	}); err != nil {
		t.Fatalf("shorten: %v", err)
	}

	got := f.run(t)
	if got.Status != StatusGap {
		t.Fatalf("the tenant's own 30-day window was ignored: %q", got.Summary)
	}
	if d, _ := got.Detail["event_days"].(int); d != 30 {
		t.Errorf("detail reports a %v-day window, want 30", got.Detail["event_days"])
	}
	if def, _ := got.Detail["defaults"].(bool); def {
		t.Error("a tenant with its own settings is reported as on the defaults")
	}
}

func TestProbeMeasuresEvidenceSeparatelyFromItsEvent(t *testing.T) {
	f := newProbeFixture(t)
	ctx := context.Background()

	// Inside the event window, past the evidence window. These are the same rows,
	// so a probe that measured one age for both would miss it entirely -- and
	// evidence is the class where holding it too long matters most.
	f.ingest(t, "with-evidence", 200*24*time.Hour, []byte("sealed-match-bytes"))
	if _, err := f.env.DB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: f.tenant.ID, EventDays: 400, EvidenceDays: 90, IncidentDays: 365,
	}); err != nil {
		t.Fatalf("set windows: %v", err)
	}

	got := f.run(t)
	if got.Status != StatusGap {
		t.Fatalf("evidence 110 days past its window was not flagged: %q", got.Summary)
	}
	if !strings.Contains(got.Summary, "evidence") {
		t.Errorf("the gap does not name evidence: %q", got.Summary)
	}
	// The event row itself is inside its window. A gap that named both classes
	// would send somebody looking for an events problem that is not there.
	if strings.Contains(got.Summary, "events at") {
		t.Errorf("a class inside its window was reported as over: %q", got.Summary)
	}
}

// TestProbeNamesWhatItCannotSweep keeps the honesty rule in the finding itself.
// A control that reads "retention: satisfied" without saying the audit log is
// held indefinitely is the checkbox this package refuses to be.
func TestProbeNamesWhatItCannotSweep(t *testing.T) {
	f := newProbeFixture(t)
	f.ingest(t, "recent", time.Hour, nil)

	detail := f.run(t).Detail
	for _, key := range []string{"audit_log_note", "quarantine_files"} {
		if v, ok := detail[key].(string); !ok || v == "" {
			t.Errorf("the finding does not say what %s retention is", key)
		}
	}
}

// The deployment-key probe. Its whole value is the one state a running system
// cannot report about itself: that the key protecting everything at rest was
// once lost and the startup check overridden.

func TestDeploymentKeyProbeIsSatisfiedWhenTheKeyIsOriginal(t *testing.T) {
	f := newProbeFixture(t)
	ctx := context.Background()
	probe := &deploymentKeyIntact{f.env.DB}

	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(ctx, `delete from deployment_key`); err != nil {
		t.Fatalf("clear: %v", err)
	}
	t.Cleanup(func() {
		c := f.env.AdminConn(t)
		_, _ = c.Exec(context.Background(), `delete from deployment_key`)
	})

	// No key configured at all: nothing is sealed, so there is nothing to lose.
	// Manual rather than satisfied -- "we hold no secrets at rest" is a
	// deployment fact this query cannot confirm.
	got, err := probe.Run(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got.Status != StatusManual {
		t.Errorf("status %q with no key recorded, want manual: %s", got.Status, got.Summary)
	}

	if _, err := f.env.DB.EstablishDeploymentKey(ctx, []byte("canary"), []byte("aaaaaaaa")); err != nil {
		t.Fatalf("establish: %v", err)
	}
	got, err = probe.Run(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Errorf("status %q for an original key, want satisfied: %s", got.Status, got.Summary)
	}
}

func TestDeploymentKeyProbeFlagsAReplacedKey(t *testing.T) {
	f := newProbeFixture(t)
	ctx := context.Background()
	probe := &deploymentKeyIntact{f.env.DB}

	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(ctx, `delete from deployment_key`); err != nil {
		t.Fatalf("clear: %v", err)
	}
	t.Cleanup(func() {
		c := f.env.AdminConn(t)
		_, _ = c.Exec(context.Background(), `delete from deployment_key`)
	})

	if err := f.env.DB.ReplaceDeploymentKey(ctx, []byte("canary"), []byte("bbbbbbbb")); err != nil {
		t.Fatalf("replace: %v", err)
	}

	got, err := probe.Run(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	// A gap, and it stays one. Everything sealed before that date is
	// unreadable, and no amount of subsequent good behaviour changes that.
	if got.Status != StatusGap {
		t.Fatalf("status %q for a replaced key, want gap: %s", got.Status, got.Summary)
	}
	if !strings.Contains(got.Summary, "replaced") {
		t.Errorf("the finding does not say what happened: %q", got.Summary)
	}
	if _, ok := got.Detail["replaced"]; !ok {
		t.Error("the finding does not carry the date it happened")
	}
}

// secretsOpenable: the probe that would have shown, on the page an auditor
// reads, that bundle publishing had been broken for days.

func TestSecretsOpenableIsSatisfiedUnderTheRightKey(t *testing.T) {
	f := newProbeFixture(t)
	sealer := testSealer(t)
	sealTestCA(t, f, sealer)

	got, err := (&secretsOpenable{f.env.DB, sealer}).Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got.Status != StatusSatisfied {
		t.Fatalf("status %q: %s", got.Status, got.Summary)
	}
	if n, _ := got.Detail["sealed_values"].(int); n != 1 {
		t.Errorf("counted %v sealed values, want 1", got.Detail["sealed_values"])
	}
}

func TestSecretsOpenableFlagsAValueSealedUnderAnotherKey(t *testing.T) {
	f := newProbeFixture(t)
	sealTestCA(t, f, testSealer(t))

	// A different key: the state after -accept-kek-change, where the canary the
	// startup check reads was written under this one and the CA was not.
	got, err := (&secretsOpenable{f.env.DB, testSealer(t)}).Run(context.Background(), f.tenant.ID)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got.Status != StatusGap {
		t.Fatalf("status %q, want gap: %s", got.Status, got.Summary)
	}
	if !strings.Contains(got.Summary, "tenant CA private key") {
		t.Errorf("the finding does not say which secret: %q", got.Summary)
	}
	// The page is read by auditors, not only administrators. Neither the
	// ciphertext nor the opaque cipher error belongs on it.
	if strings.Contains(got.Summary, "could not open sealed value") {
		t.Errorf("the finding leaks the cipher error: %q", got.Summary)
	}
}

func TestSecretsOpenableIsManualWhenThereIsNothingToOpen(t *testing.T) {
	f := newProbeFixture(t)
	ctx := context.Background()

	// No key configured at all, and separately, a key but nothing sealed. Both
	// are "we cannot answer this", not "it is fine" -- a deployment with
	// encryption switched off must not read like one where it works.
	for name, probe := range map[string]*secretsOpenable{
		"no key":      {f.env.DB, nil},
		"nothing yet": {f.env.DB, testSealer(t)},
	} {
		got, err := probe.Run(ctx, f.tenant.ID)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Status != StatusManual {
			t.Errorf("%s: status %q, want manual: %s", name, got.Status, got.Summary)
		}
	}
}

func testSealer(t *testing.T) pki.Sealer {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	s, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sealTestCA(t *testing.T, f *probeFixture, sealer pki.Sealer) {
	t.Helper()
	sealed, err := sealer.Seal(context.Background(), []byte("a private key"))
	if err != nil {
		t.Fatal(err)
	}
	id := store.NewID()
	if _, err := f.env.AdminConn(t).Exec(context.Background(), `
		insert into tenant_cas (id, tenant_id, common_name, certificate, private_key,
		                        fingerprint, not_before, not_after)
		values ($1, $2, $3, 'cert', $4, $5, now() - interval '1 day', now() + interval '365 days')`,
		id, f.tenant.ID, "CA "+id.String(), sealed, []byte("fp-"+id.String())); err != nil {
		t.Fatalf("seal CA: %v", err)
	}
}
