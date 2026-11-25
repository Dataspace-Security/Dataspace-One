package bundle_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type harness struct {
	env    *storetest.Env
	svc    *bundle.Service
	tenant store.Tenant
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}

	return &harness{
		env:    env,
		svc:    bundle.New(env.DB, sealer, time.Now),
		tenant: env.NewTenant(t, "alpha-bank"),
	}
}

// addPolicy creates an enabled policy with one published version.
func (h *harness) addPolicy(t *testing.T, name string, order int, verdict policy.Verdict) store.Policy {
	t.Helper()
	ctx := context.Background()

	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: name, Enabled: true, Severity: "high", EvalOrder: order,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	doc := policy.PolicyDocument{
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
		}},
		Action: policy.Action{Verdict: verdict, CreateIncident: true},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatalf("publish version: %v", err)
	}
	return p
}

func (h *harness) publish(t *testing.T, groupID *uuid.UUID) store.Bundle {
	t.Helper()
	record, err := h.svc.Publish(context.Background(), h.tenant.ID, groupID, nil)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	return record
}

func (h *harness) publicKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	key, err := h.svc.PublicKey(context.Background(), h.tenant.ID)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return ed25519.PublicKey(key)
}

// --- Compilation ----------------------------------------------------------

func TestPublishCompilesEnabledPolicies(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.addPolicy(t, "warn-print", 200, policy.Warn)

	record := h.publish(t, nil)
	if record.PolicyCount != 2 {
		t.Fatalf("policy count = %d, want 2", record.PolicyCount)
	}

	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(b.Policies) != 2 {
		t.Fatalf("bundle carries %d policies, want 2", len(b.Policies))
	}
	if b.Policies[0].Order > b.Policies[1].Order {
		t.Error("policies are not in evaluation order")
	}
	if !b.FailOpen {
		t.Error("FailOpen is false; the default must be open (ADR-0004)")
	}
}

// TestPublishCarriesTenantLabels: the tenant-defined-label-hierarchy
// feature's whole delivery mechanism -- a label configured through
// PutTenantLabel must reach the agent inside the signed bundle the same
// unconditional way Fingerprints already does, or detection.ParseLabelNameIn
// has nothing to check on the endpoint.
func TestPublishCarriesTenantLabels(t *testing.T) {
	h := newHarness(t)
	if _, err := h.env.DB.PutTenantLabel(context.Background(), store.TenantLabel{
		TenantID: h.tenant.ID, Name: "SECRET", Rank: 5,
	}); err != nil {
		t.Fatalf("put tenant label: %v", err)
	}

	h.publish(t, nil)

	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(b.Labels) != 1 || b.Labels[0].Name != "SECRET" || b.Labels[0].Rank != 5 {
		t.Fatalf("bundle labels = %+v, want one SECRET label with rank 5", b.Labels)
	}
}

// TestDisabledPoliciesAreNotDistributed: an agent should never hold a rule it
// is not meant to apply. Shipping it and relying on the enabled flag would mean
// a bug in the agent turns a disabled policy into an enforced one.
func TestDisabledPoliciesAreNotDistributed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	h.addPolicy(t, "enabled-one", 100, policy.Block)
	disabled := h.addPolicy(t, "disabled-one", 200, policy.Block)

	err := h.env.DB.InTenant(ctx, h.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update policies set enabled = false where id = $1`, disabled.ID)
		return err
	})
	if err != nil {
		t.Fatalf("disable policy: %v", err)
	}

	record := h.publish(t, nil)
	if record.PolicyCount != 1 {
		t.Errorf("policy count = %d, want 1 — a disabled policy was compiled in", record.PolicyCount)
	}
}

// TestBundleCitesTheExactPolicyVersion: an incident references the version that
// produced it, so a policy edited after a bundle was cut must not retroactively
// change what the fleet was enforcing.
func TestBundleCitesTheExactPolicyVersion(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.addPolicy(t, "block-usb", 100, policy.Block)

	first := h.publish(t, nil)

	// Edit the policy and publish a second bundle.
	doc := policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.Print}},
		Action: policy.Action{Verdict: policy.Warn},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatalf("publish version 2: %v", err)
	}
	second := h.publish(t, nil)

	firstBundle := decodeBundle(t, first)
	secondBundle := decodeBundle(t, second)

	if firstBundle.Policies[0].Version != 1 {
		t.Errorf("first bundle cites version %d, want 1", firstBundle.Policies[0].Version)
	}
	if secondBundle.Policies[0].Version != 2 {
		t.Errorf("second bundle cites version %d, want 2", secondBundle.Policies[0].Version)
	}
	if firstBundle.Policies[0].Action.Verdict != policy.Block {
		t.Error("the earlier bundle changed when the policy was edited")
	}
}

func decodeBundle(t *testing.T, record store.Bundle) *policy.Bundle {
	t.Helper()
	var b policy.Bundle
	if err := json.Unmarshal(record.Payload, &b); err != nil {
		t.Fatalf("decode bundle payload: %v", err)
	}
	return &b
}

// TestPublishCarriesEffectiveFeatures: the per-device feature set rides inside
// the signed bundle (FEAT-001). A DLP paid feature the tenant is entitled to
// and has assigned at group scope resolves on; a paid feature it is not
// entitled to resolves off even though it is assigned; and the bundle carrying
// the feature map still verifies under the tenant's signing key -- the map is
// inside the exact bytes the signature covers.
func TestPublishCarriesEffectiveFeatures(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)

	group, err := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "laptops")
	if err != nil {
		t.Fatal(err)
	}

	// Entitle the tenant to one DLP paid feature (ai_prompt) but not another
	// (edm), for the DLP product.
	if err := h.env.DB.SetTenantEntitlement(ctx, h.tenant.ID, store.Entitlement{
		TenantID: h.tenant.ID, Product: "dlp",
		AllowedFeatures: []string{"ai_prompt"},
	}); err != nil {
		t.Fatalf("set entitlement: %v", err)
	}
	// Assign both features on at group scope. Only the entitled one may
	// resolve on; the un-entitled assignment must not switch anything on.
	for _, feature := range []string{"ai_prompt", "edm"} {
		if err := h.env.DB.SetFeatureAssignment(ctx, h.tenant.ID, store.FeatureAssignment{
			TenantID: h.tenant.ID, Scope: "group", TargetID: group.ID.String(),
			Product: "dlp", Feature: feature, Enabled: true,
		}); err != nil {
			t.Fatalf("set assignment %s: %v", feature, err)
		}
	}

	h.publish(t, &group.ID)

	signed, err := h.svc.LatestForRing(ctx, h.tenant.ID, &group.ID, 0)
	if err != nil {
		t.Fatalf("latest for ring: %v", err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatalf("verify: %v — the feature map broke the signed payload", err)
	}

	dlp := b.Features["dlp"]
	if dlp == nil {
		t.Fatal("bundle carries no dlp feature set")
	}
	if !dlp["ai_prompt"] {
		t.Error("ai_prompt is entitled and assigned but resolved off")
	}
	if dlp["edm"] {
		t.Error("edm is assigned but not entitled; it must resolve off")
	}
	// A DLP default is always on regardless of entitlement.
	if !dlp["core"] {
		t.Error("the dlp default feature resolved off")
	}
	// Both products are resolved; the patcher set is present with its defaults.
	if b.Features["patcher"] == nil {
		t.Error("bundle carries no patcher feature set")
	}
}

// TestPublishCarriesGrantEntitledFeaturesOnPrem is the on-prem twin of
// TestPublishCarriesEffectiveFeatures (FEAT-002): with a licence grant
// configured (WithLicenceGrant) and tenant_entitlements EMPTY, the signed
// bundle must carry the grant's paid features -- the empty DB is never read as
// "no paid feature" -- and still verify under the tenant's signing key.
func TestPublishCarriesGrantEntitledFeaturesOnPrem(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)

	// On-prem: the grant is the entitlement authority for dlp. ai_prompt is
	// granted; edm is not. tenant_entitlements is left EMPTY for this tenant.
	h.svc.WithLicenceGrant(map[string][]string{"dlp": {"ai_prompt"}})

	group, err := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "laptops")
	if err != nil {
		t.Fatal(err)
	}
	// Assign both at group scope. Only the grant-entitled one may resolve on.
	for _, feature := range []string{"ai_prompt", "edm"} {
		if err := h.env.DB.SetFeatureAssignment(ctx, h.tenant.ID, store.FeatureAssignment{
			TenantID: h.tenant.ID, Scope: "group", TargetID: group.ID.String(),
			Product: "dlp", Feature: feature, Enabled: true,
		}); err != nil {
			t.Fatalf("set assignment %s: %v", feature, err)
		}
	}

	h.publish(t, &group.ID)

	signed, err := h.svc.LatestForRing(ctx, h.tenant.ID, &group.ID, 0)
	if err != nil {
		t.Fatalf("latest for ring: %v", err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatalf("verify: %v — the grant-derived feature map broke the signed payload", err)
	}

	dlp := b.Features["dlp"]
	if dlp == nil {
		t.Fatal("bundle carries no dlp feature set")
	}
	if !dlp["ai_prompt"] {
		t.Error("ai_prompt is granted and assigned but resolved off on-prem")
	}
	if dlp["edm"] {
		t.Error("edm is assigned but not granted; it must resolve off on-prem")
	}
	if !dlp["core"] {
		t.Error("the dlp default feature resolved off on-prem")
	}
}

// --- Signing and verification --------------------------------------------

func TestBundleVerifiesUnderThePinnedKey(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.publish(t, nil)

	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	if _, err := signed.Verify(h.publicKey(t), 0); err != nil {
		t.Errorf("verify: %v", err)
	}
}

// TestTamperedPayloadFailsVerification is the point of signing bundles: the
// distribution channel is authenticated, but a bundle that reached an agent by
// any other route must not be installable.
func TestTamperedPayloadFailsVerification(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.publish(t, nil)

	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}

	tampered := signed
	tampered.Payload = append([]byte(nil), signed.Payload...)
	tampered.Payload[len(tampered.Payload)/2] ^= 0xff

	if _, err := tampered.Verify(h.publicKey(t), 0); err == nil {
		t.Error("a tampered payload verified")
	}
}

func TestAnotherTenantsKeyDoesNotVerify(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.publish(t, nil)

	other := h.env.NewTenant(t, "beta-nbfc")
	otherKey, err := h.svc.PublicKey(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := h.svc.Latest(ctx, h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signed.Verify(ed25519.PublicKey(otherKey), 0); err == nil {
		t.Error("tenant A's bundle verified under tenant B's key")
	}
}

// TestVersionInEnvelopeMustMatchPayload: the version is signed inside the
// payload and also carried outside it, so editing the envelope to look newer
// than it is gets caught.
func TestVersionInEnvelopeMustMatchPayload(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.publish(t, nil)

	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}

	forged := signed
	forged.Version = signed.Version + 100

	if _, err := forged.Verify(h.publicKey(t), 0); err == nil {
		t.Error("an envelope claiming a version its payload does not carry was accepted")
	}
}

// TestRollbackIsRefused: a captured older bundle replayed at an agent must not
// quietly restore a more permissive policy set.
func TestRollbackIsRefused(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)

	first := h.publish(t, nil)
	firstSigned, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.publish(t, nil) // version 2 is now current

	// The agent holds version 2 and is offered version 1.
	_ = first
	if _, err := firstSigned.Verify(h.publicKey(t), 2); !errors.Is(err, policy.ErrRollback) {
		t.Errorf("err = %v, want ErrRollback", err)
	}
	// The same bundle at the same version is also refused: strictly newer only.
	if _, err := firstSigned.Verify(h.publicKey(t), firstSigned.Version); !errors.Is(err, policy.ErrRollback) {
		t.Errorf("err = %v, want ErrRollback for an equal version", err)
	}
}

// --- Versioning -----------------------------------------------------------

// TestVersionsAreTenantWideNotPerGroup is the property that keeps a device's
// anti-rollback check working when it moves between groups. A per-group counter
// would hand it a lower number than it already holds, and it would then refuse
// every bundle that follows.
func TestVersionsAreTenantWideNotPerGroup(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)

	groupA, err := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "laptops")
	if err != nil {
		t.Fatal(err)
	}
	groupB, err := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "servers")
	if err != nil {
		t.Fatal(err)
	}

	first := h.publish(t, &groupA.ID)
	second := h.publish(t, &groupA.ID)
	third := h.publish(t, &groupB.ID)

	if !(first.Version < second.Version && second.Version < third.Version) {
		t.Errorf("versions %d, %d, %d are not strictly increasing across groups",
			first.Version, second.Version, third.Version)
	}
}

func TestConcurrentPublishesGetDistinctVersions(t *testing.T) {
	h := newHarness(t)
	h.addPolicy(t, "block-usb", 100, policy.Block)

	const n = 8
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		versions = map[int64]bool{}
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			record, err := h.svc.Publish(context.Background(), h.tenant.ID, nil, nil)
			if err != nil {
				return
			}
			mu.Lock()
			versions[record.Version] = true
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(versions) != n {
		t.Errorf("%d concurrent publishes produced %d distinct versions", n, len(versions))
	}
}

// --- Distribution ---------------------------------------------------------

// TestGroupWithNoBundleFallsBackToTenantWide: a device in a group nobody has
// published for should still get policy. Sending nothing means it enforces
// nothing.
func TestGroupWithNoBundleFallsBackToTenantWide(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)

	tenantWide := h.publish(t, nil)

	group, err := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "new-group")
	if err != nil {
		t.Fatal(err)
	}

	signed, err := h.svc.Latest(ctx, h.tenant.ID, &group.ID)
	if err != nil {
		t.Fatalf("latest for a group with no bundle: %v", err)
	}
	if signed.Version != tenantWide.Version {
		t.Errorf("version = %d, want the tenant-wide bundle %d", signed.Version, tenantWide.Version)
	}
}

func TestLatestReportsNoBundleBeforeAnyPublish(t *testing.T) {
	h := newHarness(t)

	if _, err := h.svc.Latest(context.Background(), h.tenant.ID, nil); !errors.Is(err, bundle.ErrNoBundle) {
		t.Errorf("err = %v, want ErrNoBundle", err)
	}
}

func TestBundlesAreTenantScoped(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)
	h.publish(t, nil)

	other := h.env.NewTenant(t, "beta-nbfc")
	if _, err := h.svc.Latest(ctx, other.ID, nil); !errors.Is(err, bundle.ErrNoBundle) {
		t.Errorf("err = %v, want ErrNoBundle — tenant B can see tenant A's bundle", err)
	}

	records, err := h.env.DB.ListBundles(ctx, other.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Errorf("tenant B lists %d of tenant A's bundles", len(records))
	}
}

// --- Long-poll notifier ---------------------------------------------------

func TestNotifierWakesWaiters(t *testing.T) {
	n := bundle.NewNotifier()
	tenantID := uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), tenantID, nil, 5, time.Second)
	}()

	// Give the waiter a moment to register before notifying.
	time.Sleep(20 * time.Millisecond)
	n.Notify(tenantID, nil, 6)

	select {
	case woke := <-done:
		if !woke {
			t.Error("waiter timed out despite a newer version being published")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never returned")
	}
}

// TestNotifierIgnoresOlderVersions: a notification for a version the agent
// already holds must not end its long-poll, or every agent restarts its poll
// cycle for nothing whenever another group publishes.
func TestNotifierIgnoresOlderVersions(t *testing.T) {
	n := bundle.NewNotifier()
	tenantID := uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), tenantID, nil, 10, 300*time.Millisecond)
	}()

	time.Sleep(20 * time.Millisecond)
	n.Notify(tenantID, nil, 7)

	if woke := <-done; woke {
		t.Error("a notification for an older version ended the wait")
	}
}

func TestNotifierIsScopedToATarget(t *testing.T) {
	n := bundle.NewNotifier()
	tenantA, tenantB := uuid.New(), uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), tenantA, nil, 0, 300*time.Millisecond)
	}()

	time.Sleep(20 * time.Millisecond)
	n.Notify(tenantB, nil, 99)

	if woke := <-done; woke {
		t.Error("a publish for another tenant woke this tenant's waiter")
	}
}

func TestNotifierRespectsContextCancellation(t *testing.T) {
	n := bundle.NewNotifier()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(ctx, uuid.New(), nil, 0, time.Minute)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case woke := <-done:
		if woke {
			t.Error("Wait reported a bundle after its context was cancelled")
		}
	case <-time.After(time.Second):
		t.Fatal("Wait did not return when its context was cancelled — a disconnected agent would hold a goroutine")
	}
}

// A trial is entitled to every paid feature of both products, so a feature an
// administrator switches on for a group resolves on in that group's signed
// bundle even though nothing was bought; the day the trial is over the same
// assignment resolves off. Nothing is stored for it either way.
func TestPublishLetsALiveTrialUseAnyPaidFeatureAndNotAnEndedOne(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)

	group, err := h.env.DB.CreateDeviceGroup(ctx, h.tenant.ID, "laptops")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.SetFeatureAssignment(ctx, h.tenant.ID, store.FeatureAssignment{
		TenantID: h.tenant.ID, Scope: "group", TargetID: group.ID.String(),
		Product: "patcher", Feature: "multi_os", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	multiOS := func(plan string, ends *time.Time) bool {
		t.Helper()
		if err := h.env.DB.SetTenantPlan(ctx, h.tenant.ID, plan, ends); err != nil {
			t.Fatal(err)
		}
		h.publish(t, &group.ID)
		signed, err := h.svc.LatestForRing(ctx, h.tenant.ID, &group.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		b, err := signed.Verify(h.publicKey(t), 0)
		if err != nil {
			t.Fatal(err)
		}
		return b.Features["patcher"]["multi_os"]
	}

	future, past := time.Now().Add(72*time.Hour), time.Now().Add(-time.Hour)
	if !multiOS("trial", &future) {
		t.Error("a live trial cannot use a paid Patcher feature it assigned")
	}
	if multiOS("trial", &past) {
		t.Error("an ended trial still resolves a paid Patcher feature it never bought")
	}
	if _, err := h.env.DB.TenantEntitlement(ctx, h.tenant.ID, "patcher"); err == nil {
		t.Error("the trial overlay stored a Patcher entitlement")
	}
}

// addDeviceRule stores an enabled device-control rule compiled the way the
// API compiles it.
func (h *harness) addDeviceRule(t *testing.T, name string, order int, r policy.DeviceRule) store.Policy {
	t.Helper()
	ctx := context.Background()
	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: name, Enabled: true, Severity: "medium", EvalOrder: order,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	doc, err := r.Compile(name)
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatalf("publish version: %v", err)
	}
	return p
}

// A device-control allow whose end date has passed by the server's clock is
// not in the next bundle at all, so a device whose own clock has been set
// back cannot keep applying it; one that has not expired is there as before.
func TestAnExpiredDeviceRuleIsLeftOutOfTheNextBundle(t *testing.T) {
	h := newHarness(t)
	expired, live := time.Now().Add(-time.Hour).UTC(), time.Now().Add(24*time.Hour).UTC()
	gone := h.addDeviceRule(t, "visitor stick, yesterday", 10, policy.DeviceRule{
		Match:  policy.DeviceMatch{Kind: policy.DeviceMatchSerial, Serial: "OLD-VISITOR"},
		Action: policy.DeviceAllow, ExpiresAt: &expired,
	})
	kept := h.addDeviceRule(t, "visitor stick, today", 20, policy.DeviceRule{
		Match:  policy.DeviceMatch{Kind: policy.DeviceMatchSerial, Serial: "NEW-VISITOR"},
		Action: policy.DeviceAllow, ExpiresAt: &live,
	})
	block := h.addDeviceRule(t, "block usb", 1000, policy.DeviceRule{
		Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceBlock,
	})

	record := h.publish(t, nil)
	if record.PolicyCount != 2 {
		t.Errorf("policy count = %d, want 2", record.PolicyCount)
	}
	signed, err := h.svc.Latest(context.Background(), h.tenant.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := signed.Verify(h.publicKey(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, p := range b.Policies {
		ids[p.ID] = true
	}
	if ids[gone.ID.String()] {
		t.Error("the expired allow is in the bundle")
	}
	if !ids[kept.ID.String()] || !ids[block.ID.String()] {
		t.Errorf("the unexpired allow or the block is missing: %v", ids)
	}

	// With the device's clock an hour before the expired allow's end, the
	// stick it named is blocked: nothing in the bundle exempts it any more.
	// The unexpired allow still applies.
	write := func(serial string) policy.Decision {
		return policy.Evaluate(b, policy.Input{
			At: expired.Add(-time.Hour), Channel: policy.USB, Operation: "file_copy",
			Destination: policy.Destination{Kind: "removable", Serial: serial},
		})
	}
	if d := write("OLD-VISITOR"); d.Verdict != policy.Block {
		t.Errorf("expired allow's stick on a set-back clock: %q from %q, want block", d.Verdict, d.PolicyID)
	}
	if d := write("NEW-VISITOR"); d.Verdict != policy.Allow || d.PolicyID != kept.ID.String() {
		t.Errorf("unexpired allow's stick: %q from %q, want allow", d.Verdict, d.PolicyID)
	}
}
