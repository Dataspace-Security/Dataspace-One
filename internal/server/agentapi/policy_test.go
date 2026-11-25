package agentapi_test

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// addPolicyAndPublish gives the tenant one enabled policy and cuts a bundle.
func (f *fixture) addPolicyAndPublish(t *testing.T, name string, groupID *uuid.UUID) store.Bundle {
	t.Helper()
	ctx := t.Context()

	p, err := f.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: f.tenant.ID, Name: name, Enabled: true, Severity: "high", EvalOrder: 100,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	doc := policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
	}
	if _, err := f.env.DB.PublishVersion(ctx, f.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatalf("publish policy version: %v", err)
	}

	record, err := f.bundles.Publish(ctx, f.tenant.ID, groupID, nil)
	if err != nil {
		t.Fatalf("publish bundle: %v", err)
	}
	return record
}

func (f *fixture) getPolicy(t *testing.T, cert tls.Certificate, since int64) (*http.Response, []byte) {
	t.Helper()
	url := f.httpsrv.URL + "/api/agent/v1/policy?since=" + strconv.FormatInt(since, 10)

	resp, err := f.client(cert).Get(url)
	if err != nil {
		t.Fatalf("GET policy: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, body
}

// --- Distribution over mTLS ----------------------------------------------

func TestAgentReceivesSignedBundle(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	published := f.addPolicyAndPublish(t, "block-usb", nil)

	resp, body := f.getPolicy(t, cert, 0)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	var signed policy.SignedBundle
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatalf("decode: %v (body %s)", err, body)
	}
	if signed.Version != published.Version {
		t.Errorf("version = %d, want %d", signed.Version, published.Version)
	}

	// The agent verifies against the key it pinned at enrollment, not against
	// anything from this response.
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)
	if len(pinned) == 0 {
		t.Fatal("enrollment did not deliver a signing key to pin")
	}
	b, err := signed.Verify(pinned, 0)
	if err != nil {
		t.Fatalf("bundle does not verify under the pinned key: %v", err)
	}
	if len(b.Policies) != 1 || b.Policies[0].Name != "block-usb" {
		t.Errorf("bundle carries %d policies, want the one that was published", len(b.Policies))
	}
}

func TestPolicyRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, err := f.client().Get(f.httpsrv.URL + "/api/agent/v1/policy?since=0")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestPolicyReturns204WhenNothingIsNewer: the agent keeps enforcing what it
// holds. Returning an empty bundle instead would mean a poll timeout disarms an
// endpoint.
func TestPolicyReturns204WhenNothingIsNewer(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(200 * time.Millisecond)

	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	published := f.addPolicyAndPublish(t, "block-usb", nil)

	resp, _ := f.getPolicy(t, cert, published.Version)
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want 204 when the agent is already current", resp.StatusCode)
	}
}

func TestPolicyReturns204WhenNothingHasEverBeenPublished(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(200 * time.Millisecond)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, _ := f.getPolicy(t, cert, 0)
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want 204 before any bundle exists", resp.StatusCode)
	}
}

// pinRing puts an enrolled device in a known ring, so a test can say which side
// of a staged rollout it is on instead of depending on where its id hashes.
func (f *fixture) pinRing(t *testing.T, deviceID string, ring int16) {
	t.Helper()
	id, err := uuid.Parse(deviceID)
	if err != nil {
		t.Fatalf("parse device id: %v", err)
	}
	if err := f.env.DB.PinDeviceRing(t.Context(), f.tenant.ID, id, ring); err != nil {
		t.Fatalf("pin device to ring %d: %v", ring, err)
	}
}

// TestLongPollWakesOnPublish is the distribution latency guarantee: a policy
// change reaches a waiting agent without it re-polling.
//
// The device is pinned to the internal ring, because a publish now starts there
// (ADR-0004 §3). The guarantee this test is about is latency, not reach: for
// the ring a bundle has reached, it must arrive on the open connection.
func TestLongPollWakesOnPublish(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(10 * time.Second)

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	f.pinRing(t, enrolled.DeviceID, store.RingInternal)
	first := f.addPolicyAndPublish(t, "block-usb", nil)

	type result struct {
		status int
		body   []byte
	}
	done := make(chan result, 1)
	go func() {
		resp, body := f.getPolicy(t, cert, first.Version)
		done <- result{resp.StatusCode, body}
	}()

	// Let the request reach the notifier before publishing.
	time.Sleep(300 * time.Millisecond)
	second, err := f.bundles.Publish(t.Context(), f.tenant.ID, nil, nil)
	if err != nil {
		t.Fatalf("publish second bundle: %v", err)
	}

	select {
	case got := <-done:
		if got.status != http.StatusOK {
			t.Fatalf("status = %d, want 200 — the long-poll did not wake", got.status)
		}
		var signed policy.SignedBundle
		if err := json.Unmarshal(got.body, &signed); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if signed.Version != second.Version {
			t.Errorf("version = %d, want %d", signed.Version, second.Version)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not return after a publish")
	}
}

// TestAgentsReceiveTheirOwnTenantsBundle: two tenants, two signing keys, two
// bundles. Neither agent may receive or verify the other's.
func TestAgentsReceiveTheirOwnTenantsBundle(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(200 * time.Millisecond)
	ctx := t.Context()

	tenantB := f.env.NewTenant(t, "beta-nbfc")
	tokenB, _, err := f.service(t).CreateToken(ctx, store.EnrollmentToken{
		TenantID: tenantB.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	}, "tests@example.invalid")
	if err != nil {
		t.Fatalf("create token for tenant B: %v", err)
	}

	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, enrolledB := f.enroll(t, tokenB, "MACHINE-B")
	f.server.RefreshCAPool()

	f.addPolicyAndPublish(t, "block-usb", nil) // tenant A only

	// Tenant A's agent gets a bundle.
	respA, bodyA := f.getPolicy(t, certA, 0)
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("tenant A status = %d, want 200", respA.StatusCode)
	}

	// Tenant B has published nothing, so its agent gets nothing -- not tenant
	// A's bundle.
	respB, _ := f.getPolicy(t, certB, 0)
	if respB.StatusCode != http.StatusNoContent {
		t.Errorf("tenant B status = %d, want 204 — it may have received tenant A's bundle", respB.StatusCode)
	}

	// And tenant A's bundle does not verify under tenant B's pinned key.
	var signedA policy.SignedBundle
	if err := json.Unmarshal(bodyA, &signedA); err != nil {
		t.Fatal(err)
	}
	if len(enrolledB.SigningPublicKey) == 0 {
		t.Fatal("tenant B's agent has no pinned key")
	}
	if _, err := signedA.Verify(ed25519.PublicKey(enrolledB.SigningPublicKey), 0); err == nil {
		t.Error("tenant A's bundle verified under tenant B's pinned key")
	}

	if string(enrolledA.SigningPublicKey) == string(enrolledB.SigningPublicKey) {
		t.Error("two tenants share a bundle signing key")
	}
}

// --- Staged delivery, at the protocol boundary ----------------------------

// TestAWiderRingDoesNotReceiveAFreshBundle is ADR-0004 §3 seen from where it
// matters: the endpoint. Publishing must not put a new bundle in front of the
// whole fleet, and the place that has to be true is the wire, not the store.
func TestAWiderRingDoesNotReceiveAFreshBundle(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(200 * time.Millisecond)

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	f.pinRing(t, enrolled.DeviceID, store.RingInternal)

	// The device takes the first bundle while it is in the pilot ring, so it is
	// no longer a device holding nothing.
	first := f.addPolicyAndPublish(t, "block-usb", nil)
	if resp, _ := f.getPolicy(t, cert, 0); resp.StatusCode != http.StatusOK {
		t.Fatalf("pilot device did not get the first bundle: status %d", resp.StatusCode)
	}

	// Now move it out to the general ring and publish again.
	f.pinRing(t, enrolled.DeviceID, store.RingGeneral)
	second := f.addPolicyAndPublish(t, "block-email", nil)

	resp, _ := f.getPolicy(t, cert, first.Version)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 — a general-ring device received a bundle still in the pilot ring",
			resp.StatusCode)
	}

	// Walk the rollout out to the general ring; now it may have it.
	rl, err := f.env.DB.ActiveRollout(t.Context(), f.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	for ring := int16(store.RingCanary); ring <= store.MaxRing; ring++ {
		// expected is the ring the row holds: one below the target this advance moves to.
		if _, err := f.env.DB.AdvanceRollout(t.Context(), f.tenant.ID, rl.ID, ring-1, time.Now()); err != nil {
			t.Fatalf("advance to ring %d: %v", ring, err)
		}
	}

	resp, body := f.getPolicy(t, cert, first.Version)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 once the rollout reached the general ring", resp.StatusCode)
	}
	var signed policy.SignedBundle
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if signed.Version != second.Version {
		t.Errorf("version = %d, want %d", signed.Version, second.Version)
	}
}

// TestADeviceHoldingNothingIsNotMadeToWait covers the one deliberate exception.
//
// Rings protect a fleet from a change. A machine with no policy at all has no
// position to protect — it is allowing and logging everything — so making it
// sit out four soaks trades a real gap in coverage against a regression it
// cannot suffer.
func TestADeviceHoldingNothingIsNotMadeToWait(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(200 * time.Millisecond)

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	f.pinRing(t, enrolled.DeviceID, store.RingGeneral)
	published := f.addPolicyAndPublish(t, "block-usb", nil)

	resp, body := f.getPolicy(t, cert, 0)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 — a device with no policy was left unprotected by staging",
			resp.StatusCode)
	}
	var signed policy.SignedBundle
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if signed.Version != published.Version {
		t.Errorf("version = %d, want %d", signed.Version, published.Version)
	}
}

// TestHaltedRolloutStopsDelivering. A halt has to actually stop distribution,
// or it is a status field rather than a control.
func TestHaltedRolloutStopsDelivering(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(200 * time.Millisecond)

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	f.pinRing(t, enrolled.DeviceID, store.RingInternal)
	f.addPolicyAndPublish(t, "block-usb", nil)

	rl, err := f.env.DB.ActiveRollout(t.Context(), f.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout: %v", err)
	}
	if err := f.env.DB.HaltRollout(t.Context(), f.tenant.ID, rl.ID, "agents crashing"); err != nil {
		t.Fatalf("halt: %v", err)
	}

	if resp, _ := f.getPolicy(t, cert, 0); resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want 204 — a halted bundle was still being handed out", resp.StatusCode)
	}
}

// --- The kill switch on the heartbeat -------------------------------------

// TestHeartbeatCarriesTheKillSwitch. It rides on the heartbeat because that is
// the one exchange still working when policy distribution is what has gone
// wrong (ADR-0004 §4).
func TestHeartbeatCarriesTheKillSwitch(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	var hb struct {
		EnforcementDisabled bool   `json:"enforcement_disabled"`
		EnforcementReason   string `json:"enforcement_reason"`
	}
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat",
		protocol.Heartbeat{BundleVersion: 0})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d, body %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, &hb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if hb.EnforcementDisabled {
		t.Fatal("enforcement starts disabled")
	}

	if err := f.env.DB.SetEnforcement(t.Context(), f.tenant.ID, true, "payroll run", time.Now()); err != nil {
		t.Fatalf("throw the switch: %v", err)
	}

	resp, body = f.post(t, f.client(cert), "/api/agent/v1/heartbeat",
		protocol.Heartbeat{BundleVersion: 0})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d, body %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, &hb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !hb.EnforcementDisabled {
		t.Error("the kill switch did not reach the agent")
	}
	if hb.EnforcementReason != "payroll run" {
		t.Errorf("reason = %q, want it carried through so the agent can log why", hb.EnforcementReason)
	}
}

// TestHeartbeatRecordsHealth. The promotion gate is only as good as the numbers
// it reads, and they arrive here.
func TestHeartbeatRecordsHealth(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	hb := protocol.Heartbeat{BundleVersion: 7}
	hb.Health.Crashes = 2
	hb.Health.VerdictTimeout = 5
	hb.Health.RSSBytes = 180 << 20
	hb.Health.CPUPercent = 1.5
	hb.Health.SpoolDepth = 42

	if resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", hb); resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d, body %s", resp.StatusCode, body)
	}

	id, err := uuid.Parse(enrolled.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.PinDeviceRing(t.Context(), f.tenant.ID, id, store.RingInternal); err != nil {
		t.Fatalf("pin: %v", err)
	}

	health, err := f.env.DB.HealthForRing(t.Context(), f.tenant.ID, nil, store.RingInternal, 7,
		time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("ring health: %v", err)
	}
	if health.TotalCrashes != 2 || health.CrashedDevices != 1 {
		t.Errorf("crashes = %d over %d devices, want 2 over 1", health.TotalCrashes, health.CrashedDevices)
	}
	if health.VerdictTimeouts != 5 {
		t.Errorf("verdict timeouts = %d, want 5", health.VerdictTimeouts)
	}
	if health.MaxRSSBytes != 180<<20 {
		t.Errorf("max rss = %d, want %d", health.MaxRSSBytes, 180<<20)
	}
}

// TestAPinMadeWhileWaitingTakesEffectOnTheNextPublish: an administrator moves a
// laptop into the pilot ring to try a change on it first, then publishes. The
// laptop's agent is already holding a long-poll open. The publish must reach it
// on that connection; reading the ring once, when the poll began, left it
// waiting out the whole poll as a general-ring device.
func TestAPinMadeWhileWaitingTakesEffectOnTheNextPublish(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(20 * time.Second)

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	f.pinRing(t, enrolled.DeviceID, store.RingGeneral)
	first := f.addPolicyAndPublish(t, "block-usb", nil)

	type result struct {
		status  int
		body    []byte
		elapsed time.Duration
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		resp, body := f.getPolicy(t, cert, first.Version)
		done <- result{resp.StatusCode, body, time.Since(start)}
	}()
	time.Sleep(300 * time.Millisecond)

	f.pinRing(t, enrolled.DeviceID, store.RingInternal)
	second, err := f.bundles.Publish(t.Context(), f.tenant.ID, nil, nil)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	select {
	case got := <-done:
		if got.status != http.StatusOK {
			t.Fatalf("status = %d, want 200 — the pilot pin was not seen on the open poll", got.status)
		}
		var signed policy.SignedBundle
		if err := json.Unmarshal(got.body, &signed); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if signed.Version != second.Version {
			t.Errorf("version = %d, want %d", signed.Version, second.Version)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pinned device did not receive the publish on its open poll")
	}
}

// TestANewPublishSupersedesTheRolloutStillInProgress. Bundles are cumulative:
// v2 carries everything v1 did. Left rolling, v1's rollout kept auto-promoting
// behind the console's back -- the console, Promote and Halt only act on the
// newest -- so halting v2 to stop a bad rule did not stop v1 carrying the same
// rule out to the whole fleet.
func TestANewPublishSupersedesTheRolloutStillInProgress(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()

	f.addPolicyAndPublish(t, "block-usb", nil)
	older, err := f.env.DB.ActiveRollout(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout after first publish: %v", err)
	}

	if _, err := f.bundles.Publish(ctx, f.tenant.ID, nil, nil); err != nil {
		t.Fatalf("second publish: %v", err)
	}
	newer, err := f.env.DB.ActiveRollout(ctx, f.tenant.ID)
	if err != nil {
		t.Fatalf("active rollout after second publish: %v", err)
	}
	if newer.ID == older.ID {
		t.Fatal("the second publish did not start its own rollout")
	}

	// Nothing but the newest may still be widening: the promoter would take
	// any rolling rollout whose soak has passed.
	ready, err := f.env.DB.RolloutsReadyToPromote(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("rollouts ready to promote: %v", err)
	}
	for _, r := range ready {
		if r.ID == older.ID {
			t.Fatalf("the superseded v%d rollout is still eligible for auto-promotion", older.BundleVersion)
		}
	}

	// And halting the newest leaves nothing of this tenant rolling.
	if err := f.env.DB.HaltRollout(ctx, f.tenant.ID, newer.ID, "bad rule"); err != nil {
		t.Fatalf("halt: %v", err)
	}
	if _, err := f.env.DB.ActiveRollout(ctx, f.tenant.ID); !errors.Is(err, store.ErrNoRollout) {
		t.Fatalf("after halting the newest, ActiveRollout err = %v, want ErrNoRollout — an older rollout is still live", err)
	}
}
