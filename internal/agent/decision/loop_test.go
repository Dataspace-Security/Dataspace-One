package decision_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/agent/collector"
	"github.com/dataspace-security/dlp/internal/agent/decision"
	"github.com/dataspace-security/dlp/internal/detection"
	"github.com/dataspace-security/dlp/internal/policy"
)

// fixedBundle is a BundleSource that always serves the same policy.
type fixedBundle struct{ bundle *policy.Bundle }

func (f fixedBundle) Bundle() *policy.Bundle { return f.bundle }

// blockRestrictedToUSB is the canonical policy: restricted data must not reach
// removable media.
func blockRestrictedToUSB() *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-usb", Version: 1, Name: "block-usb", Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
			}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

// synthAadhaar builds a checksum-valid Aadhaar number. Generated rather than
// copied, so no real identifier is in this repository.
func synthAadhaar(t *testing.T) string {
	t.Helper()
	const payload = "23456789012"
	cd, ok := detection.VerhoeffCheckDigit(payload)
	if !ok {
		t.Fatal("could not generate a test Aadhaar number")
	}
	return payload + string(cd)
}

func newLoop(bundle *policy.Bundle) *decision.Loop {
	return decision.New(fixedBundle{bundle}, decision.Options{
		AgentVersion: "test",
		DeviceID:     "dev-1",
		DefaultUser:  "samiran@bank.example",
		Now:          func() time.Time { return time.Now().UTC() },
	})
}

// writeFile creates a file with the given content and returns an observation
// describing it.
func writeFile(t *testing.T, name, content string) (string, int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, info.Size()
}

func usbCopy(path string, size int64) collector.Observation {
	return collector.Observation{
		Channel:     collector.ChannelUSB,
		Operation:   collector.OpCreate,
		OccurredAt:  time.Now().UTC(),
		Actor:       collector.Actor{User: "samiran@bank.example", Process: "explorer.exe"},
		Object:      collector.Object{Path: path, Size: size},
		Destination: collector.Destination{Kind: "removable", Volume: "E:"},
	}
}

// --- The pipeline ---------------------------------------------------------

func TestRestrictedFileToUSBIsBlocked(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	path, size := writeFile(t, "customers.csv",
		"name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	if got.Verdict != policy.Block {
		t.Errorf("verdict = %q, want block", got.Verdict)
	}
	if got.Event.Classification.Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED", got.Event.Classification.Label)
	}
	if got.Event.Verdict.PolicyID != "pol-usb" {
		t.Errorf("policy id = %q, want the policy that decided", got.Event.Verdict.PolicyID)
	}
	if got.Event.Object.SHA256 == "" {
		t.Error("no content hash was recorded")
	}
}

// TestMonitorModeDecidesButDoesNotApply is the ADR-0002 property: the verdict
// exists from day one, so enforcement is wiring a shim to an existing decision
// rather than retrofitting decisions later.
func TestMonitorModeDecidesButDoesNotApply(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if got.Verdict != policy.Block {
		t.Errorf("verdict = %q, want block to be computed even in monitor mode", got.Verdict)
	}
	if got.Applied {
		t.Error("monitor mode applied a verdict")
	}
	if got.Event.Verdict.Enforced {
		t.Error("the event claims enforcement in monitor mode")
	}
	if got.Event.Agent.Mode != "monitor" {
		t.Errorf("mode = %q, want monitor", got.Event.Agent.Mode)
	}
}

func TestEnforceModeApplies(t *testing.T) {
	loop := decision.New(fixedBundle{blockRestrictedToUSB()}, decision.Options{
		Enforce: true, AgentVersion: "test", DeviceID: "dev-1",
	})
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Applied || !got.Event.Verdict.Enforced {
		t.Error("enforce mode did not apply the verdict")
	}
}

// TestNoBundleAllowsAndLogs: an agent that has never received policy must not
// invent one, and must not block. Failing closed on first boot would brick the
// machine the agent was installed to protect.
func TestNoBundleAllowsAndLogs(t *testing.T) {
	loop := newLoop(nil)
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Log {
		t.Errorf("verdict = %q, want log when no policy is installed", got.Verdict)
	}
	if got.Applied {
		t.Error("something was enforced with no policy installed")
	}
}

func TestOrdinaryFileIsAllowed(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	path, size := writeFile(t, "notes.txt", "lunch at one, remember the slides")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict == policy.Block {
		t.Errorf("an ordinary file was blocked (label %q)", got.Event.Classification.Label)
	}
}

// --- Cheap filters --------------------------------------------------------

// TestCheapFiltersSkipInspection: the cheapest inspection is the one that does
// not happen. These filters are what keep the agent inside a 2% CPU budget on a
// machine with a sync client running.
func TestCheapFiltersSkipInspection(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	secret := "aadhaar: " + synthAadhaar(t)

	binary, binarySize := writeFile(t, "setup.exe", secret)
	doc, docSize := writeFile(t, "report.docx", secret)

	cases := map[string]collector.Observation{
		"binary extension": usbCopy(binary, binarySize),
		"deletion":         {Channel: collector.ChannelFile, Operation: collector.OpDelete, Object: collector.Object{Path: doc, Size: docSize}},
		"empty file":       {Channel: collector.ChannelFile, Operation: collector.OpCreate, Object: collector.Object{Path: doc, Size: 0}},
		"nothing to read":  {Channel: collector.ChannelClipboard, Operation: collector.OpCopyOut},
	}

	for name, obs := range cases {
		got, err := loop.Evaluate(obs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Inspected {
			t.Errorf("%s: content was inspected", name)
		}
		if got.Verdict == policy.Block {
			t.Errorf("%s: produced a block verdict without inspecting anything", name)
		}
	}
}

func TestAgentOwnStateIsNotInspected(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())

	dir := filepath.Join(t.TempDir(), "Dataspace", "spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "p0-abc.evt")
	if err := os.WriteFile(path, []byte("aadhaar: "+synthAadhaar(t)), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loop.Evaluate(usbCopy(path, 100))
	if err != nil {
		t.Fatal(err)
	}
	if got.Inspected {
		t.Error("the agent inspected its own spool, which would feed itself")
	}
}

// TestMissingFileIsRecordedNotDropped: files vanish and get locked constantly
// on a live endpoint. Knowing a restricted-looking path went to a USB stick is
// worth something even when the bytes could not be read.
func TestMissingFileIsRecordedNotDropped(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())

	obs := usbCopy(filepath.Join(t.TempDir(), "gone.csv"), 1024)
	got, err := loop.Evaluate(obs)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Inspected {
		t.Error("a missing file was reported as inspected")
	}
	if got.Event.Object.Path != obs.Object.Path {
		t.Error("the observation was dropped instead of being recorded")
	}
}

// --- Content handling -----------------------------------------------------

func TestInlineContentIsInspected(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-clip", Version: 1, Enabled: true, Order: 10,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.Clipboard}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
			}},
			Action: policy.Action{Verdict: policy.Warn},
		}},
		DefaultVerdict: policy.Log,
	})

	got, err := loop.Evaluate(collector.Observation{
		Channel:     collector.ChannelClipboard,
		Operation:   collector.OpCopyOut,
		OccurredAt:  time.Now().UTC(),
		Destination: collector.Destination{Kind: "internal"},
		Inline:      []byte("aadhaar number is " + synthAadhaar(t)),
	})
	if err != nil {
		t.Fatal(err)
	}

	if !got.Inspected {
		t.Fatal("clipboard content was not inspected")
	}
	if got.Verdict != policy.Warn {
		t.Errorf("verdict = %q, want warn", got.Verdict)
	}
}

// TestEventCarriesNoContent is the privacy guarantee from ARCHITECTURE §5: file
// contents and unredacted match values never leave the endpoint.
func TestEventCarriesNoContent(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	aadhaar := synthAadhaar(t)
	path, size := writeFile(t, "customers.csv", "aadhaar,"+aadhaar+"\n")

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	// The identifier must not appear anywhere in the outbound event.
	body, err := marshal(got.Event)
	if err != nil {
		t.Fatal(err)
	}
	if contains(body, aadhaar) {
		t.Error("the outbound event contains the identifier that was detected")
	}

	if len(got.Event.Matches) == 0 {
		t.Fatal("no detector results were reported")
	}
	for _, m := range got.Event.Matches {
		if m.Detector == "aadhaar" && m.Count < 1 {
			t.Error("the aadhaar detector reported no matches")
		}
	}
}

func TestLargeFileIsTruncatedNotSkipped(t *testing.T) {
	loop := decision.New(fixedBundle{blockRestrictedToUSB()}, decision.Options{
		MaxInspectBytes: 512, AgentVersion: "test", DeviceID: "dev-1",
	})

	// Secret at the start, then padding well past the budget.
	content := "aadhaar: " + synthAadhaar(t) + "\n" + string(make([]byte, 8192))
	path, size := writeFile(t, "big.csv", content)

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Inspected {
		t.Fatal("a large file was not inspected at all")
	}
	if got.Verdict != policy.Block {
		t.Errorf("verdict = %q, want the truncated prefix to still be inspected", got.Verdict)
	}
}

// --- Verdict cache --------------------------------------------------------

// TestRepeatedFileUsesTheCache: the same file gets touched constantly by
// editors, sync clients, and backup agents. Re-inspecting megabytes each time
// is the difference between an agent nobody notices and one that gets
// uninstalled for being slow.
func TestRepeatedFileUsesTheCache(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	first, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	second, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if first.Verdict != second.Verdict {
		t.Errorf("cached verdict %q differs from the first %q", second.Verdict, first.Verdict)
	}
	// Distinct event ids: a cached verdict is still a separate observation.
	if first.Event.EventID == second.Event.EventID {
		t.Error("two observations produced the same event id")
	}
}

// TestCacheIsKeyedOnChannel: the same file to a different destination is a
// different question, and must not reuse the previous answer.
func TestCacheIsKeyedOnChannel(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	toUSB, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	local := usbCopy(path, size)
	local.Channel = collector.ChannelFile
	local.Destination = collector.Destination{Kind: "internal"}

	toDisk, err := loop.Evaluate(local)
	if err != nil {
		t.Fatal(err)
	}

	if toUSB.Verdict != policy.Block {
		t.Fatalf("USB copy verdict = %q, want block", toUSB.Verdict)
	}
	if toDisk.Verdict == policy.Block {
		t.Error("a local write reused the USB verdict from the cache")
	}
}

func contains(haystack []byte, needle string) bool {
	return len(needle) > 0 && indexOf(haystack, needle) >= 0
}

func indexOf(haystack []byte, needle string) int {
	n := []byte(needle)
	for i := 0; i+len(n) <= len(haystack); i++ {
		match := true
		for j := range n {
			if haystack[i+j] != n[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func marshal(v any) ([]byte, error) { return json.Marshal(v) }
