package decision_test

import (
	"os"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// blockRestrictedOnUSB mirrors blockRestrictedToUSB but matches on the
// resolved label directly rather than a specific detector, so it fires on a
// label a sidecar floor raised with nothing in the content for any detector
// to find.
func blockRestrictedOnUSB() *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-restricted-usb", Version: 1, Name: "block-restricted-usb", Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Data: &policy.DataCondition{Label: "RESTRICTED"}},
			}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

func writeSidecar(t *testing.T, path, label string) {
	t.Helper()
	if err := os.WriteFile(path+".dlplabel", []byte(label), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestUserAppliedFloorRaisesTheLabel is the point of the feature: a strategy
// memo with no regulated identifier in it, marked Restricted by a person, is
// treated as Restricted by policy -- not merely reported as one.
func TestUserAppliedFloorRaisesTheLabel(t *testing.T) {
	loop := newLoop(blockRestrictedOnUSB())
	path, size := writeFile(t, "strategy-memo.docx", "Draft: Q3 acquisition targets, do not distribute.")
	writeSidecar(t, path, "Restricted")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got.Verdict != policy.Block {
		t.Errorf("verdict = %q, want block -- the floor must reach policy, not just the label", got.Verdict)
	}
	if got.Event.Classification.Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED", got.Event.Classification.Label)
	}
	if !got.Event.Classification.UserApplied {
		t.Error("UserApplied = false, want true -- nothing in the content explains this label on its own")
	}
}

// TestUserAppliedFloorNeverLowersALabel: a floor is a floor, not a ceiling.
// Detection already found something worse than what the sidecar names, and
// the sidecar must not be able to talk a genuinely restricted file down.
func TestUserAppliedFloorNeverLowersALabel(t *testing.T) {
	loop := newLoop(blockRestrictedOnUSB())
	path, size := writeFile(t, "customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	writeSidecar(t, path, "Internal")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got.Event.Classification.Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED -- a lower floor must not downgrade what detection found",
			got.Event.Classification.Label)
	}
	if got.Event.Classification.UserApplied {
		t.Error("UserApplied = true, but the floor did not raise anything -- detection already exceeded it")
	}
}

// TestNoSidecarMeansNoFloor: the overwhelming common case. Most files carry
// no sidecar at all, and that must look identical to how it looked before
// this feature existed.
func TestNoSidecarMeansNoFloor(t *testing.T) {
	loop := newLoop(blockRestrictedOnUSB())
	path, size := writeFile(t, "ordinary.docx", "Nothing sensitive here.")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got.Event.Classification.Label != "INTERNAL" {
		t.Errorf("label = %q, want INTERNAL", got.Event.Classification.Label)
	}
	if got.Event.Classification.UserApplied {
		t.Error("UserApplied = true with no sidecar file present")
	}
}

// TestUserAppliedFloorIgnoresAnUnrecognisedName: a typo or a stray sidecar
// left by something else must fail closed to "no floor", not panic and not
// silently pick an arbitrary label.
func TestUserAppliedFloorIgnoresAnUnrecognisedName(t *testing.T) {
	loop := newLoop(blockRestrictedOnUSB())
	path, size := writeFile(t, "ordinary.docx", "Nothing sensitive here.")
	writeSidecar(t, path, "TopSecret")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got.Event.Classification.Label != "INTERNAL" {
		t.Errorf("label = %q, want INTERNAL -- an unrecognised sidecar name must not raise anything",
			got.Event.Classification.Label)
	}
}

// TestUserAppliedFloorDoesNotApplyToInlineContent: clipboard and prompt text
// have no file path, so there is nothing on disk a sidecar could sit beside.
// The floor must be a no-op there, not a panic on an empty path.
func TestUserAppliedFloorDoesNotApplyToInlineContent(t *testing.T) {
	loop := newLoop(blockRestrictedOnUSB())

	got, err := loop.Evaluate(collector.Observation{
		Channel:     collector.ChannelClipboard,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now().UTC(),
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte("nothing sensitive"),
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got.Event.Classification.UserApplied {
		t.Error("UserApplied = true for inline content, which has no path a sidecar could exist at")
	}
}
