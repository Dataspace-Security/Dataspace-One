package decision_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/policy"
)

// Detector content, from the endpoint's side.
//
// Two properties matter more than "does a pack apply". A pack that does not
// verify against the vendor key compiled into the *agent* must not be applied,
// because a content pack is an instruction about what to look for and a forged
// one is an instruction to stop looking. And a pack that fails for any reason
// must leave the endpoint on its built-in detectors rather than unprotected.

// vendorKey installs a throwaway vendor key for the duration of a test, the way
// a test deployment does.
func vendorKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(license.VendorKeyEnv, base64.StdEncoding.EncodeToString(pub))
	return priv
}

func packWithNewHandle(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	token, err := content.Sign(priv, content.Pack{
		Version: 3, Released: time.Now().UTC(), MinEngine: 1,
		Extension: detection.Extension{
			Tables: map[string][]string{detection.TableUPIHandles: {"newpsp"}},
		},
	})
	if err != nil {
		t.Fatalf("sign pack: %v", err)
	}
	return token
}

// bundleWith is the canonical policy plus a content pack.
func bundleWithContent(token string) *policy.Bundle {
	b := blockRestrictedToUSB()
	b.Content = token
	return b
}

// upiHits runs one observation carrying a VPA and reports how many UPI matches
// the loop found.
func upiHits(t *testing.T, l *decision.Loop, vpa string) int {
	t.Helper()
	res, err := l.Evaluate(collector.Observation{
		Channel:     collector.ChannelClipboard,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now().UTC(),
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte("pay to " + vpa + " as agreed"),
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	n := 0
	for _, m := range res.Event.Matches {
		if m.Detector == "upi_vpa" {
			n += m.Count
		}
	}
	return n
}

func TestAPackInTheBundleChangesWhatTheEndpointDetects(t *testing.T) {
	priv := vendorKey(t)

	plain := newLoop(blockRestrictedToUSB())
	if got := upiHits(t, plain, "ramesh@newpsp"); got != 0 {
		t.Fatalf("precondition: the built-in set already knows @newpsp (%d)", got)
	}

	withPack := newLoop(bundleWithContent(packWithNewHandle(t, priv)))
	if got := upiHits(t, withPack, "ramesh@newpsp"); got != 1 {
		t.Fatalf("the content pack did not reach detection (%d matches)", got)
	}
	if withPack.ContentRejected() {
		t.Fatal("a pack that applied cleanly was reported as refused")
	}
	if v := withPack.ContentVersion(); v != 3 {
		t.Fatalf("content version %d, want 3", v)
	}
}

// The property that makes carrying the signature worthwhile. The bundle is
// signed by the tenant's key and the agent pinned it, so this pack arrived over
// trusted transport -- and is still refused, because a control plane that has
// been taken over must not be able to tell a fleet what to stop looking for.
func TestAPackSignedByTheWrongKeyIsRefusedEvenInsideASignedBundle(t *testing.T) {
	vendorKey(t) // the agent's key

	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := packWithNewHandle(t, other)

	l := newLoop(bundleWithContent(forged))
	if got := upiHits(t, l, "ramesh@newpsp"); got != 0 {
		t.Fatalf("a pack signed by a foreign key was applied (%d matches)", got)
	}
	if v := l.ContentVersion(); v != 0 {
		t.Fatalf("a refused pack was reported as in use (version %d)", v)
	}
	// And it says so. The rejection is the security signal -- an endpoint
	// refusing content it was handed is a corrupt file on one machine and a
	// tampered distribution path across several -- and without this it lives
	// only in the local log.
	if !l.ContentRejected() {
		t.Fatal("a forged pack was refused silently; nothing will ever report it")
	}
}

// And the endpoint is still protected. A rejected pack is not an excuse to stop
// detecting: the built-in set is complete on its own.
func TestARefusedPackLeavesTheBuiltInDetectorsWorking(t *testing.T) {
	vendorKey(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	l := newLoop(bundleWithContent(packWithNewHandle(t, other)))
	res, err := l.Evaluate(collector.Observation{
		Channel:     collector.ChannelClipboard,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now().UTC(),
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte("aadhaar " + synthAadhaar(t) + " and aadhaar " + synthAadhaar(t)),
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	found := false
	for _, m := range res.Event.Matches {
		if m.Detector == "aadhaar" {
			found = true
		}
	}
	if !found {
		t.Fatal("a bad content pack disarmed the built-in detectors")
	}
}

// A corrupt or truncated pack -- a file copied badly onto removable media, which
// is how these travel -- must behave the same way.
func TestACorruptPackFallsBackRatherThanFailing(t *testing.T) {
	vendorKey(t)
	for name, token := range map[string]string{
		"truncated": "dscon1.AAAA",
		"junk":      "not-a-pack-at-all",
		"future":    "dscon9.AAAA.AAAA",
	} {
		l := newLoop(bundleWithContent(token))
		if got := upiHits(t, l, "ramesh@newpsp"); got != 0 {
			t.Errorf("%s: applied (%d matches)", name, got)
		}
		// Still detecting: the call above did not error out.
		if v := l.ContentVersion(); v != 0 {
			t.Errorf("%s: reported as in use (version %d)", name, v)
		}
		if !l.ContentRejected() {
			t.Errorf("%s: refused silently", name)
		}
	}
}

// A bundle with no pack is the ordinary case and must stay on the built-ins
// without touching any of this.
func TestNoPackMeansTheBuiltInSet(t *testing.T) {
	vendorKey(t)
	l := newLoop(blockRestrictedToUSB())
	if v := l.ContentVersion(); v != 0 {
		t.Fatalf("a bundle with no pack reported version %d", v)
	}
	// And no rejection: nothing was offered, so nothing was refused. Reporting
	// one here would put a security alert on every device in a deployment that
	// simply has no pack.
	if l.ContentRejected() {
		t.Fatal("a device with no pack reported refusing one")
	}
	if got := upiHits(t, l, "ramesh@oksbi"); got != 1 {
		t.Fatalf("a built-in handle stopped working (%d matches)", got)
	}
}

// A build with no vendor key at all -- every development build -- must fall back
// rather than panic on the key lookup.
func TestABuildWithNoVendorKeyFallsBack(t *testing.T) {
	priv := vendorKey(t)
	token := packWithNewHandle(t, priv)
	t.Setenv(license.VendorKeyEnv, "")

	l := newLoop(bundleWithContent(token))
	if got := upiHits(t, l, "ramesh@newpsp"); got != 0 {
		t.Fatalf("a pack was applied with no key to verify it (%d matches)", got)
	}
}

// The detector set is rebuilt when content changes and not otherwise. Policy is
// republished constantly and content rarely; recompiling regexes on every
// publish would put that cost on every file the fleet touches.
func TestTheDetectorSetIsBuiltOncePerContentChange(t *testing.T) {
	priv := vendorKey(t)
	token := packWithNewHandle(t, priv)

	b := bundleWithContent(token)
	l := decision.New(fixedBundle{b}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "samiran@bank.example",
		Now: func() time.Time { return time.Now().UTC() },
	})

	for range 5 {
		if got := upiHits(t, l, "ramesh@newpsp"); got != 1 {
			t.Fatalf("detection changed between evaluations (%d)", got)
		}
	}
	if v := l.ContentVersion(); v != 3 {
		t.Fatalf("content version %d, want 3", v)
	}

	// A new pack version swaps the set.
	next, err := content.Sign(priv, content.Pack{
		Version: 4, Released: time.Now().UTC(), MinEngine: 1,
		Extension: detection.Extension{
			Tables: map[string][]string{detection.TableUPIHandles: {"otherpsp"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Content = next
	if got := upiHits(t, l, "ramesh@otherpsp"); got != 1 {
		t.Fatalf("the replacement pack was not picked up (%d)", got)
	}
	if got := upiHits(t, l, "ramesh@newpsp"); got != 0 {
		t.Fatalf("the previous pack is still in effect (%d)", got)
	}
	if v := l.ContentVersion(); v != 4 {
		t.Fatalf("content version %d, want 4", v)
	}
}

// The pack that would be most damaging is one that turns detection down. It
// cannot: an Extension only adds. Recorded as a test because it is a property of
// the format rather than of any check, and a future field could quietly break it.
func TestAPackCannotRemoveADetector(t *testing.T) {
	priv := vendorKey(t)
	token, err := content.Sign(priv, content.Pack{
		Version: 5, Released: time.Now().UTC(), MinEngine: 1,
		Extension: detection.Extension{
			Terms: map[string][]string{"aadhaar": {"kyc"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	l := newLoop(bundleWithContent(token))
	res, err := l.Evaluate(collector.Observation{
		Channel:     collector.ChannelClipboard,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now().UTC(),
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte("aadhaar " + synthAadhaar(t) + " and aadhaar " + synthAadhaar(t)),
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	var ids []string
	for _, m := range res.Event.Matches {
		ids = append(ids, m.Detector)
	}
	if !strings.Contains(strings.Join(ids, ","), "aadhaar") {
		t.Fatalf("a content pack removed a built-in detector; matches were %v", ids)
	}
}
