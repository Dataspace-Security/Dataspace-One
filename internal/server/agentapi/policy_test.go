package agentapi_test

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/policy"
	"github.com/dataspace-security/dlp/internal/server/store"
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

// TestLongPollWakesOnPublish is the distribution latency guarantee: a policy
// change reaches a waiting agent without it re-polling.
func TestLongPollWakesOnPublish(t *testing.T) {
	f := newFixture(t)
	f.server.SetPollTimeout(10 * time.Second)

	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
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
	})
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
