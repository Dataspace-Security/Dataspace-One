package decision_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/dataspace-security/dssone/internal/policy"
)

// referenceMemo is long enough to produce a real number of shingles --
// internal/fingerprint's own test fixture, reused here so the two suites
// agree on what "a document" looks like.
const referenceMemo = `This confidential internal memorandum describes the proposed merger terms
between Acme Corporation and Globex Industries scheduled for the third
quarter of next year. The board of directors has approved a preliminary
valuation of four hundred million dollars subject to due diligence review by
outside counsel and the audit committee before any public announcement is
made to shareholders or regulatory authorities in either jurisdiction.`

func buildFingerprintIndex(t *testing.T, name string) fingerprint.Index {
	t.Helper()
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	b, err := fingerprint.NewBuilder(name, 200, salt)
	if err != nil {
		t.Fatal(err)
	}
	b.AddText(referenceMemo)
	if b.Shingles() == 0 {
		t.Fatal("fixture memo produced no shingles")
	}
	return b.Build()
}

func bundleWithFingerprint(idx fingerprint.Index) *policy.Bundle {
	return &policy.Bundle{
		Version:        1,
		DefaultVerdict: policy.Log,
		FailOpen:       true,
		Fingerprints:   []fingerprint.Index{idx},
	}
}

// TestAFingerprintMatchRaisesTheLabelToRestricted is the property the whole
// feature exists for: a file that is a known-sensitive reference document,
// or an excerpt of one, is restricted whatever the pattern detectors made
// of it -- the same unconditional raise exact data matching gets.
func TestAFingerprintMatchRaisesTheLabelToRestricted(t *testing.T) {
	idx := buildFingerprintIndex(t, "merger-memo")
	l := newLoop(bundleWithFingerprint(idx))

	path, size := writeFile(t, "forwarded.txt", referenceMemo)
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if res.Event.Classification.Label != "RESTRICTED" {
		t.Fatalf("label = %q, want %q", res.Event.Classification.Label, "RESTRICTED")
	}
	if len(res.Event.Fingerprints) != 1 {
		t.Fatalf("Fingerprints = %v, want exactly one hit", res.Event.Fingerprints)
	}
	hit := res.Event.Fingerprints[0]
	if hit.Name != "merger-memo" {
		t.Errorf("hit.Name = %q, want %q", hit.Name, "merger-memo")
	}
	if hit.Matched != hit.Total {
		t.Errorf("hit.Matched = %d, hit.Total = %d, want equal for the exact reference text", hit.Matched, hit.Total)
	}
	if hit.Similarity != 1.0 {
		t.Errorf("hit.Similarity = %v, want 1.0", hit.Similarity)
	}
}

// TestUnrelatedContentDoesNotRaiseTheLabel: a bundle carrying a fingerprint
// must not affect a file that has nothing to do with it -- the "costs
// nothing unused" property matchFingerprints' own comment states.
func TestUnrelatedContentDoesNotRaiseTheLabel(t *testing.T) {
	idx := buildFingerprintIndex(t, "merger-memo")
	l := newLoop(bundleWithFingerprint(idx))

	path, size := writeFile(t, "lunch.txt", "Team lunch is at noon on Friday in the main cafeteria, see you there.")
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if res.Event.Classification.Label == "RESTRICTED" {
		t.Fatal("unrelated content was labelled restricted")
	}
	if len(res.Event.Fingerprints) != 0 {
		t.Fatalf("Fingerprints = %v, want none", res.Event.Fingerprints)
	}
}

// TestAnEmptyBundleCarriesNoFingerprintEvidence: the zero-configuration
// case. A bundle with no fingerprints must not even attempt a scan, and the
// event must carry an empty list rather than a null bytes' worth of
// difference nobody asked for.
func TestAnEmptyBundleCarriesNoFingerprintEvidence(t *testing.T) {
	l := newLoop(&policy.Bundle{Version: 1, DefaultVerdict: policy.Log, FailOpen: true})

	path, size := writeFile(t, "whatever.txt", referenceMemo)
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Event.Fingerprints) != 0 {
		t.Fatalf("Fingerprints = %v, want none with no fingerprints configured", res.Event.Fingerprints)
	}
}

// bundleBlockingMemoOverAIPrompt pairs the fixture fingerprint with a policy
// naming it: docs/features/01-detection-classification.md's own gap --
// "no policy condition selects a fingerprint by name" -- so a tenant can
// write "block only if this specific memo leaves via ai_prompt" instead of
// only ever getting the unconditional Restricted raise above.
func bundleBlockingMemoOverAIPrompt(idx fingerprint.Index) *policy.Bundle {
	return &policy.Bundle{
		Version:      1,
		Fingerprints: []fingerprint.Index{idx},
		Policies: []policy.Policy{{
			ID: "pol-memo-ai", Version: 1, Enabled: true, Order: 10,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.AIPrompt}},
				{Data: &policy.DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.5}},
			}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

// TestAFingerprintConditionBlocksOverTheNamedChannel is the end-to-end
// property the policy-condition gap existed for: the same reference
// document, pasted into an AI prompt, is blocked by a rule that names it --
// not merely restricted-and-logged by the unconditional raise every match
// already gets regardless of policy.
func TestAFingerprintConditionBlocksOverTheNamedChannel(t *testing.T) {
	idx := buildFingerprintIndex(t, "merger-memo")
	l := newLoop(bundleBlockingMemoOverAIPrompt(idx))

	res, err := l.Evaluate(collector.Observation{
		Channel:    collector.ChannelAIPrompt,
		Operation:  collector.OpPrompt,
		OccurredAt: time.Now().UTC(),
		Destination: collector.Destination{
			Kind: "external", Domain: "chatgpt.com",
		},
		Inline: []byte(referenceMemo),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != policy.Block {
		t.Fatalf("verdict = %q, want block: a policy naming the matched fingerprint did not fire", res.Verdict)
	}
	if res.Event.Verdict.PolicyID != "pol-memo-ai" {
		t.Errorf("Verdict.PolicyID = %q, want the deciding policy recorded", res.Event.Verdict.PolicyID)
	}
}

// TestAFingerprintConditionDoesNotBlockOverAnUnnamedChannel proves the
// condition is actually scoping the verdict, not just riding the
// unconditional Restricted raise: the same document over usb still raises
// the label (TestAFingerprintMatchRaisesTheLabelToRestricted already proves
// that part), but the policy named here is ai_prompt-only, so it must not
// fire and the fleet default (log) applies.
func TestAFingerprintConditionDoesNotBlockOverAnUnnamedChannel(t *testing.T) {
	idx := buildFingerprintIndex(t, "merger-memo")
	l := newLoop(bundleBlockingMemoOverAIPrompt(idx))

	path, size := writeFile(t, "forwarded.txt", referenceMemo)
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict == policy.Block {
		t.Error("a rule scoped to ai_prompt fired on a usb copy of the same document")
	}
	if res.Event.Classification.Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED: the unconditional raise must still apply "+
			"even though the channel-scoped policy did not fire", res.Event.Classification.Label)
	}
}

// TestDatasetHitsReachTheEvent is regression coverage for a real bug found
// while wiring fingerprint evidence the same way: protocol.Event.Datasets
// was never actually populated from the decision loop's own match --
// datasetHits existed and was correct, but nothing called it. Fixed
// alongside the fingerprint wiring since both flow through the same Event
// literal; this test is what would have caught it.
func TestDatasetHitsReachTheEvent(t *testing.T) {
	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	b, err := edm.NewBuilder("customers", []string{"name", "account"}, 10, salt)
	if err != nil {
		t.Fatal(err)
	}
	b.AddRow([]string{"Priya Sharma", "5010023456001"})
	index := b.Build()

	l := newLoop(&policy.Bundle{
		Version: 1, DefaultVerdict: policy.Log, FailOpen: true,
		Datasets: []edm.Index{index},
	})

	path, size := writeFile(t, "export.csv",
		"name,account\nPriya Sharma,5010023456001\nSomeone Else,9999999999999\n")
	res, err := l.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if res.Event.Classification.Label != "RESTRICTED" {
		t.Fatalf("label = %q, want %q", res.Event.Classification.Label, "RESTRICTED")
	}
	if len(res.Event.Datasets) != 1 {
		t.Fatalf("Datasets = %v, want exactly one hit", res.Event.Datasets)
	}
	if res.Event.Datasets[0].Dataset != "customers" {
		t.Errorf("Datasets[0].Dataset = %q, want %q", res.Event.Datasets[0].Dataset, "customers")
	}
	if res.Event.Datasets[0].Records < 1 {
		t.Errorf("Datasets[0].Records = %d, want at least 1", res.Event.Datasets[0].Records)
	}
}
