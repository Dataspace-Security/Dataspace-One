package licensing_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The term the fixtures live in. A fixed window, so "expired" and "in grace" are
// positions on a line rather than arithmetic against the machine's clock.
var (
	termStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	termEnd   = termStart.AddDate(1, 0, 0)
	midTerm   = termStart.AddDate(0, 6, 0)
)

type harness struct {
	env    *storetest.Env
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	deploy store.Deployment
	now    time.Time
	tenant store.Tenant
}

func newHarness(t *testing.T) *harness { return newHarnessAt(t, midTerm) }

// newHarnessAt starts the deployment at a given moment. It matters more than it
// looks: establishing the deployment stamps the clock high-water mark, and the
// mark only ratchets forward, so a deployment first started mid-term can never
// afterwards be told that it is before the term.
func newHarnessAt(t *testing.T, at time.Time) *harness {
	t.Helper()
	// A database of this test's own. Everything here is deployment-wide -- the
	// seat count spans every tenant, the identity and the clock high-water mark
	// are one row each -- so tests sharing a database would read each other's
	// devices as their own fleet.
	env := storetest.NewIsolatedEnv(t, "licensing")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	h := &harness{env: env, pub: pub, priv: priv, now: at}
	h.deploy, err = env.DB.EstablishDeployment(context.Background(), h.now)
	if err != nil {
		t.Fatalf("establish deployment: %v", err)
	}
	h.tenant = env.NewTenant(t, "alpha-bank")
	return h
}

func (h *harness) licenceFor(t *testing.T, l license.License) string {
	t.Helper()
	token, err := license.Sign(h.priv, l)
	if err != nil {
		t.Fatalf("sign licence: %v", err)
	}
	return token
}

// seats builds a licence for n devices over the standard term.
func (h *harness) seats(n int) license.License {
	return license.License{
		ID: "DS-TEST", Customer: "Alpha Bank Ltd", Edition: "private",
		IssuedAt: termStart, NotBefore: termStart, ExpiresAt: termEnd,
		MaxDevices: n,
	}
}

func (h *harness) load(t *testing.T, l license.License) *licensing.Service {
	t.Helper()
	svc, err := licensing.Load(h.env.DB, licensing.Options{
		Token:      h.licenceFor(t, l),
		PublicKey:  h.pub,
		Deployment: h.deploy,
		Now:        func() time.Time { return h.now },
	})
	if err != nil {
		t.Fatalf("load licence: %v", err)
	}
	return svc
}

// enroll puts a device on the books, the way the enrollment service would.
func (h *harness) enroll(t *testing.T, tenantID uuid.UUID, machineID string) store.Device {
	t.Helper()
	d, err := h.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID:  tenantID,
		MachineID: machineID,
		Hostname:  machineID,
		OS:        "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", machineID, err)
	}
	return d
}

func TestADeviceEnrollsWhileThereAreSeats(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(3))
	h.enroll(t, h.tenant.ID, "m-1")

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-2"); err != nil {
		t.Fatalf("second of three seats refused: %v", err)
	}
}

func TestTheSeatCapIsEnforced(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(2))
	h.enroll(t, h.tenant.ID, "m-1")
	h.enroll(t, h.tenant.ID, "m-2")

	err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-3")
	if !errors.Is(err, licensing.ErrSeatsExhausted) {
		t.Fatalf("third enrollment on a two-seat licence gave %v", err)
	}
	// Callers match on the parent. If the specific errors ever stop wrapping it,
	// enrollment starts treating a refusal as a server error.
	if !errors.Is(err, licensing.ErrRefused) {
		t.Fatalf("%v does not wrap ErrRefused", err)
	}
}

// The seat cap covers the installation, not a tenant. A bank hosting three
// subsidiaries here bought one fleet.
func TestSeatsAreCountedAcrossEveryTenant(t *testing.T) {
	h := newHarness(t)
	other := h.env.NewTenant(t, "beta-nbfc")
	svc := h.load(t, h.seats(2))

	h.enroll(t, h.tenant.ID, "m-1")
	h.enroll(t, other.ID, "m-1") // same machine id, different tenant: a second seat

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-2"); !errors.Is(err, licensing.ErrSeatsExhausted) {
		t.Fatalf("a second tenant's devices did not count against the cap: %v", err)
	}
}

// The deliberate hole in the cap. A laptop being rebuilt lands on the row it
// already has and consumes nothing, so a fleet sitting exactly on its cap must
// still be able to reinstall a machine. Refusing would quietly disarm an
// endpoint the customer has already paid for.
func TestAMachineAlreadyEnrolledIsAdmittedAtTheCap(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(2))
	h.enroll(t, h.tenant.ID, "m-1")
	h.enroll(t, h.tenant.ID, "m-2")

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-1"); err != nil {
		t.Fatalf("reinstalling a machine already on the books was refused: %v", err)
	}
}

// And the same machine, over a fleet that is already past its cap -- which is
// what a customer looks like the day after their licence is downgraded.
func TestAMachineAlreadyEnrolledIsAdmittedOverTheCap(t *testing.T) {
	h := newHarness(t)
	for _, id := range []string{"m-1", "m-2", "m-3"} {
		h.enroll(t, h.tenant.ID, id)
	}
	svc := h.load(t, h.seats(2))

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-2"); err != nil {
		t.Fatalf("over-cap reinstall refused: %v", err)
	}
	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-4"); !errors.Is(err, licensing.ErrSeatsExhausted) {
		t.Fatalf("a new machine over the cap was admitted: %v", err)
	}
}

// Retiring is how an operator hands a seat back, and a large part of why the
// console has the button. If retired devices kept their seat, a fleet that had
// replaced every laptop once would be permanently full.
func TestRetiringADeviceFreesItsSeat(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(2))
	old := h.enroll(t, h.tenant.ID, "m-1")
	h.enroll(t, h.tenant.ID, "m-2")

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-3"); !errors.Is(err, licensing.ErrSeatsExhausted) {
		t.Fatalf("precondition: expected the fleet to be full, got %v", err)
	}
	if _, err := h.env.DB.RetireDevice(context.Background(), h.tenant.ID, old.ID, "replaced", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-3"); err != nil {
		t.Fatalf("seat not released by retirement: %v", err)
	}
}

func TestAnExpiredLicenceStillEnrolsDuringGrace(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(10))
	h.now = termEnd.Add(24 * time.Hour)

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-1"); err != nil {
		t.Fatalf("a day past expiry should still enrol: %v", err)
	}
}

func TestEnrollmentStopsWhenGraceEnds(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(10))
	h.now = termEnd.Add(licensing.Grace + time.Hour)

	err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-1")
	if !errors.Is(err, licensing.ErrExpired) {
		t.Fatalf("past grace gave %v, want ErrExpired", err)
	}
}

// Even then. An endpoint already in the field is not disarmed by an unpaid
// invoice: the machine is rebuilt, the agent re-enrols, protection continues.
func TestAnExistingMachineReenrolsAfterGraceEnds(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(10))
	h.enroll(t, h.tenant.ID, "m-1")
	h.now = termEnd.Add(licensing.Grace + 365*24*time.Hour)

	if err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-1"); err != nil {
		t.Fatalf("a long-expired licence refused a rebuild of a known machine: %v", err)
	}
}

func TestALicenceThatHasNotStartedIsRefused(t *testing.T) {
	// Started before the term, or the high-water mark would already have seen
	// mid-term and the question could not arise.
	h := newHarnessAt(t, termStart.Add(-48*time.Hour))
	svc := h.load(t, h.seats(10))
	h.now = termStart.Add(-24 * time.Hour)

	err := svc.CheckEnrollment(context.Background(), h.tenant.ID, "m-1")
	if !errors.Is(err, licensing.ErrNotYetValid) {
		t.Fatalf("before the term gave %v, want ErrNotYetValid", err)
	}
}

// The clock ratchet. An air-gapped machine's clock is whatever somebody set, and
// setting it back is the obvious way to extend a licence for ever.
func TestTurningTheClockBackDoesNotReviveAnExpiredLicence(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)

	// Time passes normally, past the licence and past its grace, and the
	// deployment stamps what it saw.
	h.now = termEnd.Add(licensing.Grace + 48*time.Hour)
	if _, err := h.env.DB.AdvanceClock(ctx, h.now); err != nil {
		t.Fatalf("advance clock: %v", err)
	}
	// A new process starts, with the clock wound back into the term.
	h.deploy, _ = h.env.DB.EstablishDeployment(ctx, h.now)
	h.now = midTerm
	svc := h.load(t, h.seats(10))

	err := svc.CheckEnrollment(ctx, h.tenant.ID, "m-1")
	if !errors.Is(err, licensing.ErrExpired) {
		t.Fatalf("a wound-back clock revived the licence: %v", err)
	}

	st, err := svc.State(ctx)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if !st.ClockBehind {
		t.Fatal("the rollback is enforced but not reported; an operator sees nothing")
	}
}

// The other direction: an ordinary clock correction of a few seconds is not an
// event, and reporting it as one trains operators to ignore the warning.
func TestASmallClockCorrectionIsNotReported(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.env.DB.AdvanceClock(ctx, h.now.Add(time.Minute)); err != nil {
		t.Fatalf("advance clock: %v", err)
	}
	h.deploy, _ = h.env.DB.EstablishDeployment(ctx, h.now)
	svc := h.load(t, h.seats(10))

	st, err := svc.State(ctx)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if st.ClockBehind {
		t.Fatal("a one-minute correction was reported as the clock going backwards")
	}
}

func TestTheClockHighWaterOnlyMovesForward(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)

	ahead := h.now.Add(72 * time.Hour)
	if _, err := h.env.DB.AdvanceClock(ctx, ahead); err != nil {
		t.Fatalf("advance: %v", err)
	}
	got, err := h.env.DB.AdvanceClock(ctx, h.now.Add(-72*time.Hour))
	if err != nil {
		t.Fatalf("advance backwards: %v", err)
	}
	if !got.Equal(ahead) {
		t.Fatalf("high water moved backwards to %s, want %s", got, ahead)
	}
}

// Binding is the only thing preventing one agreement covering two production
// installations.
func TestALicenceBoundToAnotherDeploymentIsRefused(t *testing.T) {
	h := newHarness(t)
	l := h.seats(10)
	l.Deployment = uuid.NewString()

	_, err := licensing.Load(h.env.DB, licensing.Options{
		Token:      h.licenceFor(t, l),
		PublicKey:  h.pub,
		Deployment: h.deploy,
		Now:        func() time.Time { return h.now },
	})
	if !errors.Is(err, licensing.ErrWrongDeployment) {
		t.Fatalf("a licence for another installation loaded: %v", err)
	}
}

func TestALicenceBoundToThisDeploymentLoads(t *testing.T) {
	h := newHarness(t)
	l := h.seats(10)
	l.Deployment = h.deploy.ID.String()
	svc := h.load(t, l)

	st, err := svc.State(context.Background())
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if !st.Bound {
		t.Fatal("a bound licence did not report itself bound")
	}
}

// The identity has to survive a restart, or a bound licence stops verifying the
// second time the server comes up.
func TestTheDeploymentIdentityIsStable(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	again, err := h.env.DB.EstablishDeployment(ctx, h.now.Add(time.Hour))
	if err != nil {
		t.Fatalf("establish again: %v", err)
	}
	if again.ID != h.deploy.ID {
		t.Fatalf("identity changed on restart: %s then %s", h.deploy.ID, again.ID)
	}
	if !again.InstalledAt.Equal(h.deploy.InstalledAt) {
		t.Fatalf("installed_at moved: %s then %s", h.deploy.InstalledAt, again.InstalledAt)
	}
}

// A database problem is not a licence refusal. Collapsing the two would mean a
// blip reads as an unlicensed fleet and starts turning endpoints away.
func TestAStoreFailureIsNotARefusal(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(10))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := svc.CheckEnrollment(ctx, h.tenant.ID, "m-1")
	if err == nil {
		t.Fatal("a dead context produced no error at all")
	}
	if errors.Is(err, licensing.ErrRefused) {
		t.Fatalf("a store failure was reported as a licence refusal: %v", err)
	}
}

// The unlicensed deployment: the multi-tenant service, and every development
// build. Every method has to be safe on a nil service or the wiring has to grow
// a conditional at each call site, which is where one gets forgotten.
func TestAnUnlicensedDeploymentEnforcesNothing(t *testing.T) {
	var svc *licensing.Service
	if err := svc.CheckEnrollment(context.Background(), uuid.New(), "m-1"); err != nil {
		t.Fatalf("nil service refused an enrollment: %v", err)
	}
	st, err := svc.State(context.Background())
	if err != nil {
		t.Fatalf("nil service state: %v", err)
	}
	if st.Licensed {
		t.Fatal("nil service reported itself licensed")
	}
	svc.Run(context.Background(), nil, nil) // returns immediately, does not panic
}

// GrantFor is the on-prem entitlement authority, covering the patcher product
// as well as DLP. For "dlp" it hands back the historical five paid features;
// for a product the loaded dslic1 licence does not grant it reports absent; and
// a nil (unlicensed) service reports absent for every product so the caller
// falls back to the catalogue.
func TestGrantFor(t *testing.T) {
	h := newHarness(t)
	svc := h.load(t, h.seats(10))

	g, ok := svc.GrantFor(license.ProductDLP)
	if !ok {
		t.Fatal("dlp grant reported absent on a licensed deployment")
	}
	if g.Product != license.ProductDLP {
		t.Fatalf("grant product %q, want %q", g.Product, license.ProductDLP)
	}
	if strings.Join(g.PaidFeatures, ",") != "ai_prompt,edm,siem,ticketing,sso" {
		t.Fatalf("dlp grant features %v, want the five historical paid features", g.PaidFeatures)
	}

	if _, ok := svc.GrantFor(license.ProductPatcher); ok {
		t.Fatal("a dslic1 licence reported a patcher grant it does not carry")
	}

	var nilSvc *licensing.Service
	if _, ok := nilSvc.GrantFor(license.ProductDLP); ok {
		t.Fatal("nil service reported a dlp grant")
	}
	if _, ok := nilSvc.GrantFor(license.ProductPatcher); ok {
		t.Fatal("nil service reported a patcher grant")
	}
}

func TestStateReportsSeatsAndGrace(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	svc := h.load(t, h.seats(4))
	h.enroll(t, h.tenant.ID, "m-1")
	h.enroll(t, h.tenant.ID, "m-2")

	st, err := svc.State(ctx)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if st.SeatsUsed != 2 || st.SeatsMax != 4 {
		t.Fatalf("seats %d/%d, want 2/4", st.SeatsUsed, st.SeatsMax)
	}
	if st.OverSeats {
		t.Fatal("two of four seats reported as over the cap")
	}

	h.now = termEnd.Add(24 * time.Hour)
	st, err = svc.State(ctx)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if st.Status != license.StatusExpired || !st.InGrace {
		t.Fatalf("a day past expiry: status %s, in grace %v", st.Status, st.InGrace)
	}
	if !st.GraceEndsAt.Equal(termEnd.Add(licensing.Grace)) {
		t.Fatalf("grace ends %s, want %s", st.GraceEndsAt, termEnd.Add(licensing.Grace))
	}
}

func TestSeatUsageKnowsWhichMachinesAreAlreadyHere(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	other := h.env.NewTenant(t, "beta-nbfc")
	h.enroll(t, h.tenant.ID, "m-1")

	used, known, err := h.env.DB.SeatUsage(ctx, h.tenant.ID, "m-1")
	if err != nil {
		t.Fatalf("seat usage: %v", err)
	}
	if used != 1 || !known {
		t.Fatalf("used %d known %v, want 1 true", used, known)
	}
	// The same machine id under a different tenant is a different machine.
	if _, known, err = h.env.DB.SeatUsage(ctx, other.ID, "m-1"); err != nil {
		t.Fatalf("seat usage: %v", err)
	} else if known {
		t.Fatal("a machine id was recognised across a tenant boundary")
	}
}
