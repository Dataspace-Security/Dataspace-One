package policycache_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/policycache"
	"github.com/dataspace-security/dssone/internal/policy"
)

type signer struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{public: pub, private: priv}
}

// sign builds a bundle the way the control plane does: sign the exact bytes
// that get stored, and carry the version both inside and outside.
func (s signer) sign(t *testing.T, version int64, policies ...policy.Policy) policy.SignedBundle {
	t.Helper()

	payload, err := json.Marshal(policy.Bundle{
		TenantID:       "tenant",
		Version:        version,
		Policies:       policies,
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy.SignedBundle{
		Version:   version,
		Payload:   payload,
		Signature: ed25519.Sign(s.private, payload),
	}
}

// signFeatures builds a signed bundle that also carries an effective feature
// set, so FeatureOn has a verified bundle to read from.
func (s signer) signFeatures(t *testing.T, version int64, features map[string]map[string]bool) policy.SignedBundle {
	t.Helper()

	payload, err := json.Marshal(policy.Bundle{
		TenantID:       "tenant",
		Version:        version,
		Policies:       []policy.Policy{blockUSB()},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
		Features:       features,
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy.SignedBundle{
		Version:   version,
		Payload:   payload,
		Signature: ed25519.Sign(s.private, payload),
	}
}

func blockUSB() policy.Policy {
	return policy.Policy{
		ID: "pol-1", Version: 1, Name: "block-usb", Enabled: true, Order: 100,
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: policy.Block},
	}
}

func TestInstallAndServe(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	if cache.Version() != 0 {
		t.Errorf("version = %d before any install, want 0", cache.Version())
	}
	if cache.Bundle() != nil {
		t.Error("a fresh cache reports a bundle")
	}

	if _, err := cache.Install(s.sign(t, 5, blockUSB())); err != nil {
		t.Fatalf("install: %v", err)
	}
	if cache.Version() != 5 {
		t.Errorf("version = %d, want 5", cache.Version())
	}
	if b := cache.Bundle(); b == nil || len(b.Policies) != 1 {
		t.Error("the installed bundle is not being served")
	}
}

// TestBundleSignedByAnotherKeyIsRefused: the pinned key is the whole basis of
// policy trust. Without this check, anything that can write to the agent's data
// directory can set policy.
func TestBundleSignedByAnotherKeyIsRefused(t *testing.T) {
	real, attacker := newSigner(t), newSigner(t)
	cache, err := policycache.Open(t.TempDir(), real.public)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cache.Install(attacker.sign(t, 1, blockUSB())); err == nil {
		t.Fatal("a bundle signed by another key was installed")
	}
	if cache.Version() != 0 {
		t.Error("a refused bundle changed the installed version")
	}
}

func TestTamperedPayloadIsRefused(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	signed := s.sign(t, 1, blockUSB())
	signed.Payload = append([]byte(nil), signed.Payload...)
	signed.Payload[len(signed.Payload)/2] ^= 0xff

	if _, err := cache.Install(signed); err == nil {
		t.Fatal("a tampered bundle was installed")
	}
}

// TestRollbackIsRefused: a captured older bundle replayed at an agent must not
// quietly restore a more permissive policy set.
func TestRollbackIsRefused(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cache.Install(s.sign(t, 10, blockUSB())); err != nil {
		t.Fatal(err)
	}

	if _, err := cache.Install(s.sign(t, 9, blockUSB())); !errors.Is(err, policy.ErrRollback) {
		t.Errorf("err = %v, want ErrRollback", err)
	}
	if _, err := cache.Install(s.sign(t, 10, blockUSB())); !errors.Is(err, policy.ErrRollback) {
		t.Errorf("err = %v, want ErrRollback for the same version", err)
	}
	if cache.Version() != 10 {
		t.Errorf("version = %d, want the bundle to be unchanged at 10", cache.Version())
	}
}

// TestSurvivesRestart: enforcement must not lapse because the service
// restarted. A machine that boots with no policy is a machine with no
// protection until the network comes back.
func TestSurvivesRestart(t *testing.T) {
	s := newSigner(t)
	dir := t.TempDir()

	first, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Install(s.sign(t, 7, blockUSB())); err != nil {
		t.Fatal(err)
	}

	second, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if second.Version() != 7 {
		t.Errorf("version after restart = %d, want 7", second.Version())
	}
	if b := second.Bundle(); b == nil || len(b.Policies) != 1 {
		t.Error("the bundle did not survive the restart")
	}
}

// TestStoredBundleIsReverifiedOnLoad: the bundle sits on a disk a local
// administrator can write to. Trusting it because we wrote it once would make
// the signature decorative.
func TestStoredBundleIsReverifiedOnLoad(t *testing.T) {
	s := newSigner(t)
	dir := t.TempDir()

	first, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	// Two installs, so a genuine previous bundle exists to fall back to.
	if _, err := first.Install(s.sign(t, 2, blockUSB())); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Install(s.sign(t, 3, blockUSB())); err != nil {
		t.Fatal(err)
	}

	// Rewrite the stored bundle with one signed by somebody else.
	attacker := newSigner(t)
	forged := attacker.sign(t, 99, policy.Policy{
		ID: "evil", Version: 1, Enabled: true,
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: policy.Allow},
	})
	body, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}

	second, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	if second.Version() == 99 {
		t.Fatal("a forged bundle on disk was loaded and trusted")
	}
	// It falls back to the previous, genuinely signed bundle rather than
	// starting with no policy at all.
	if second.Version() != 2 {
		t.Errorf("version = %d, want the last genuine bundle (2)", second.Version())
	}
}

// TestNoUsableBundleIsNotFatal: a first-boot agent, or one whose only stored
// bundle is unreadable, must still start. Reporting version 0 is what makes the
// control plane send it policy.
func TestNoUsableBundleIsNotFatal(t *testing.T) {
	s := newSigner(t)
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "bundle.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	cache, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatalf("open with an unreadable bundle: %v", err)
	}
	if cache.Version() != 0 {
		t.Errorf("version = %d, want 0", cache.Version())
	}
	if cache.Bundle() != nil {
		t.Error("an unreadable bundle is being served")
	}
}

// TestRollbackRestoresThePreviousBundle: the escape hatch for a policy that
// verifies, self-tests, and then turns out to be blocking everyone's work.
func TestRollbackRestoresThePreviousBundle(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cache.Install(s.sign(t, 1, blockUSB())); err != nil {
		t.Fatal(err)
	}
	bad := blockUSB()
	bad.Name = "over-broad"
	if _, err := cache.Install(s.sign(t, 2, bad)); err != nil {
		t.Fatal(err)
	}
	if cache.Version() != 2 {
		t.Fatalf("version = %d, want 2", cache.Version())
	}

	restored, err := cache.Rollback()
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if restored.Version != 1 {
		t.Errorf("rolled back to version %d, want 1", restored.Version)
	}
	if cache.Version() != 1 {
		t.Errorf("cache serves version %d after rollback, want 1", cache.Version())
	}
}

// TestSelfTestRejectsAnUnevaluableBundle: a bundle that crashes the evaluator
// would take down the decision loop on the first intercepted file. Catching it
// on one synthetic input before installing is much cheaper than catching it
// fleet-wide.
func TestSelfTestRejectsAnUnevaluableBundle(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	// A deeply self-nested condition: cheap to write, expensive to evaluate.
	deep := policy.Condition{Channel: []policy.Channel{policy.USB}}
	for i := 0; i < 200; i++ {
		inner := deep
		deep = policy.Condition{Not: &inner}
	}
	odd := policy.Policy{
		ID: "deep", Version: 1, Enabled: true, Order: 1,
		Match:  deep,
		Action: policy.Action{Verdict: policy.Block},
	}

	// This one should still evaluate; the assertion is that installing it does
	// not panic and the cache stays coherent either way.
	if _, err := cache.Install(s.sign(t, 1, odd)); err != nil {
		t.Logf("bundle refused by self-test: %v", err)
		if cache.Version() != 0 {
			t.Error("a refused bundle was installed anyway")
		}
		return
	}
	if cache.Version() != 1 {
		t.Errorf("version = %d, want 1", cache.Version())
	}
}

// TestFeatureOnFailsClosedWithNoBundle: a device holding no verified bundle
// has no entitlements, so every paid add-on reads off. This is the fail-closed
// half of the gate -- paid add-ons stay dark until a signed bundle says
// otherwise (the DLP core path is gated elsewhere and stays fail-open).
func TestFeatureOnFailsClosedWithNoBundle(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	if cache.Bundle() != nil {
		t.Fatal("a fresh cache reports a bundle")
	}
	for _, f := range []string{"ai_prompt", "edm", "discovery", "staged_rollout", "multi_os", "auto_approve"} {
		if cache.FeatureOn("dlp", f) {
			t.Errorf("FeatureOn(dlp, %q) = true with no verified bundle, want false", f)
		}
		if cache.FeatureOn("patcher", f) {
			t.Errorf("FeatureOn(patcher, %q) = true with no verified bundle, want false", f)
		}
	}
}

// TestFeatureOnReadsTheVerifiedBundle: once a signed bundle carrying a feature
// set is installed, FeatureOn returns the carried value -- true for an
// effective feature, false for one the bundle does not turn on and for an
// unknown product/feature. Because the cache only ever stores a bundle that
// passed Verify, a true here means effective-and-verified.
func TestFeatureOnReadsTheVerifiedBundle(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cache.Install(s.signFeatures(t, 1, map[string]map[string]bool{
		"dlp":     {"ai_prompt": true, "edm": false, "discovery": true},
		"patcher": {"staged_rollout": true, "auto_approve": false},
	})); err != nil {
		t.Fatalf("install: %v", err)
	}

	cases := []struct {
		product, feature string
		want             bool
	}{
		{"dlp", "ai_prompt", true},
		{"dlp", "discovery", true},
		{"dlp", "edm", false},  // carried but off
		{"dlp", "siem", false}, // absent feature
		{"patcher", "staged_rollout", true},
		{"patcher", "auto_approve", false},
		{"other", "whatever", false}, // absent product
	}
	for _, c := range cases {
		if got := cache.FeatureOn(c.product, c.feature); got != c.want {
			t.Errorf("FeatureOn(%q, %q) = %v, want %v", c.product, c.feature, got, c.want)
		}
	}
}

// TestFeatureOnWithNilFeatureMapIsOff: a verified bundle that carries no
// feature set at all (an un-upgraded compile path, or an older signature) must
// leave every paid add-on off rather than panic on a nil map.
func TestFeatureOnWithNilFeatureMapIsOff(t *testing.T) {
	s := newSigner(t)
	cache, err := policycache.Open(t.TempDir(), s.public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Install(s.sign(t, 1, blockUSB())); err != nil {
		t.Fatalf("install: %v", err)
	}
	if b := cache.Bundle(); b == nil {
		t.Fatal("bundle not served after install")
	}
	if cache.FeatureOn("dlp", "ai_prompt") {
		t.Error("FeatureOn returned true for a bundle with no feature set")
	}
}

func TestOpenRequiresAPinnedKey(t *testing.T) {
	if _, err := policycache.Open(t.TempDir(), nil); err == nil {
		t.Error("a cache opened with no pinned key")
	}
	if _, err := policycache.Open(t.TempDir(), ed25519.PublicKey("short")); err == nil {
		t.Error("a cache opened with a malformed pinned key")
	}
}

// TestOlderBundleOnDiskIsRefusedAfterRestart: DLP-3. A validly signed but
// older bundle copied back into place must not be accepted on restart just
// because the in-memory version floor was lost with the process.
func TestOlderBundleOnDiskIsRefusedAfterRestart(t *testing.T) {
	s := newSigner(t)
	dir := t.TempDir()

	first, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	old := s.sign(t, 2, blockUSB())
	for _, b := range []policy.SignedBundle{old, s.sign(t, 3, blockUSB()), s.sign(t, 4, blockUSB())} {
		if _, err := first.Install(b); err != nil {
			t.Fatal(err)
		}
	}

	// Put the genuinely signed version 2 back as both current and previous.
	body, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bundle.json", "bundle.prev.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	second, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	if v := second.Version(); v == 2 {
		t.Fatal("an older signed bundle on disk was accepted after a restart")
	}
	// And the control plane can still install a newer one.
	if _, err := second.Install(s.sign(t, 5, blockUSB())); err != nil {
		t.Fatalf("install after refusing the old bundle: %v", err)
	}
}

// TestDeliberateRollbackSurvivesRestart: DLP-3's floor follows an operator's
// Rollback down, so the bundle they chose is still served after a restart.
func TestDeliberateRollbackSurvivesRestart(t *testing.T) {
	s := newSigner(t)
	dir := t.TempDir()

	first, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{1, 2} {
		if _, err := first.Install(s.sign(t, v, blockUSB())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := first.Rollback(); err != nil {
		t.Fatal(err)
	}

	second, err := policycache.Open(dir, s.public)
	if err != nil {
		t.Fatal(err)
	}
	if v := second.Version(); v != 1 {
		t.Errorf("version after rollback and restart = %d, want 1", v)
	}
}
