package decision_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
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

// TestEventsCarryTheBundleVersionThatDecidedThem: the server compares block
// and warn rates between bundle versions before promoting a rollout, and that
// comparison is only as good as the version on each event. A device without
// a bundle has none to report.
func TestEventsCarryTheBundleVersionThatDecidedThem(t *testing.T) {
	b := blockRestrictedToUSB()
	b.Version = 42
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	got, err := newLoop(b).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Event.Agent.BundleVersion != 42 {
		t.Errorf("bundle version on the event = %d, want 42", got.Event.Agent.BundleVersion)
	}

	none, err := newLoop(nil).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if none.Event.Agent.BundleVersion != 0 {
		t.Errorf("bundle version without a bundle = %d, want 0", none.Event.Agent.BundleVersion)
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

	// A real executable (MZ header, binary bytes). Text named .exe is a
	// disguise and is inspected (TestATextFileWithAnImageNameIsInspected).
	binary, binarySize := writeFile(t, "setup.exe", "MZ"+strings.Repeat("\x00", 64)+secret)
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

// TestAFIMChangeReachesPolicy is the property the whole FIM branch in
// Evaluate exists for: shouldSkip's cheap-filter path hard-codes Allow and
// never calls policy.Evaluate at all, which would make a tenant's warn/
// create_incident policy on this channel unreachable. A FIM observation must
// take a different path than an ordinary skip.
func TestAFIMChangeReachesPolicy(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-fim", Version: 1, Enabled: true, Order: 10,
			Match:  policy.Condition{All: []policy.Condition{{Channel: []policy.Channel{policy.FIM}}}},
			Action: policy.Action{Verdict: policy.Warn, CreateIncident: true, NotifyUser: false},
		}},
		DefaultVerdict: policy.Log,
	})

	// A path whose content, if it were ever read, would trigger the aadhaar
	// detector -- proving the assertion below that Inspected is false is
	// actually testing something, not passing by coincidence on an empty file.
	path, size := writeFile(t, "hosts", "aadhaar "+synthAadhaar(t))

	got, err := loop.Evaluate(collector.Observation{
		Channel:   collector.ChannelFIM,
		Operation: collector.OpIntegrityChanged,
		Object:    collector.Object{Path: path, Size: size},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got.Verdict != policy.Warn {
		t.Fatalf("verdict = %q, want warn -- the fim policy above was never evaluated", got.Verdict)
	}
	if got.Inspected {
		t.Error("a FIM observation had its content inspected; the signal is that the file changed, not what it now contains")
	}
}

// TestRedactContentMasksAnAIPrompt is the AI-DLP redaction path end to end:
// a policy that asks to mask sensitive spans, rather than only block the
// operation, produces masked content the browser channel can send back.
func TestRedactContentMasksAnAIPrompt(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-ai-redact", Version: 1, Enabled: true, Order: 10,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.AIPrompt}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
			}},
			Action: policy.Action{Verdict: policy.Block, RedactContent: true},
		}},
		DefaultVerdict: policy.Log,
	})

	aadhaar := synthAadhaar(t)
	got, err := loop.Evaluate(collector.Observation{
		Channel:     collector.ChannelAIPrompt,
		Operation:   collector.OpPrompt,
		OccurredAt:  time.Now().UTC(),
		Destination: collector.Destination{Kind: "external", Domain: "chatgpt.com"},
		Inline:      []byte("summarise this: aadhaar " + aadhaar),
	})
	if err != nil {
		t.Fatal(err)
	}

	if got.Verdict != policy.Block {
		t.Fatalf("verdict = %q, want block -- redaction composes with the verdict, it does not replace it", got.Verdict)
	}
	if got.RedactedContent == "" {
		t.Fatal("RedactedContent is empty; the browser channel has nothing to send back")
	}
	if strings.Contains(got.RedactedContent, aadhaar) {
		t.Errorf("RedactedContent = %q, still contains the raw identifier", got.RedactedContent)
	}
	if !strings.Contains(got.RedactedContent, "summarise this") {
		t.Errorf("RedactedContent = %q, lost text outside the matched span", got.RedactedContent)
	}
	// A prompt gets a typed placeholder, not a mask.
	if got.RedactedContent != "summarise this: aadhaar [AADHAAR-1]" {
		t.Errorf("RedactedContent = %q, want a typed placeholder", got.RedactedContent)
	}
	if !got.Event.Verdict.Redacted {
		t.Error("Event.Verdict.Redacted = false, want true -- the wire event must say content was actually rewritten")
	}
}

// TestRedactContentIsInertWithoutInlineContent confirms a file-channel policy
// carrying RedactContent does not fabricate content there is nowhere to send:
// only a synchronous channel (the browser's) can act on it, and only inline
// content -- never a file already on disk -- is ever masked.
func TestRedactContentIsInertWithoutInlineContent(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-usb-redact", Version: 1, Enabled: true, Order: 10,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
			}},
			Action: policy.Action{Verdict: policy.Block, RedactContent: true},
		}},
		DefaultVerdict: policy.Log,
	})

	path, size := writeFile(t, "customers.csv", "aadhaar,"+synthAadhaar(t))
	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if got.Verdict != policy.Block {
		t.Fatalf("verdict = %q, want block", got.Verdict)
	}
	if got.RedactedContent != "" {
		t.Errorf("RedactedContent = %q, want empty for a file-based observation", got.RedactedContent)
	}
	if got.Event.Verdict.Redacted {
		t.Error("Event.Verdict.Redacted = true, want false -- nothing was actually rewritten")
	}
}

// buildMacroDoc is a minimal but structurally real macro-bearing OOXML part
// set: cdr.Sanitize only needs to find one of the three fixed macro part
// names to have something to remove, so unlike internal/cdr's own test
// fixture this does not need the content-type override or relationship
// parts a full .docm carries -- those are exercised by internal/cdr's own
// tests, not this package's.
func buildMacroDoc(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range map[string]string{
		"word/document.xml":   "<w:document>real content, unrelated to any macro</w:document>",
		"word/vbaProject.bin": "fake vba binary payload standing in for a real compiled macro project",
	} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatalf("create part %q: %v", name, err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatalf("write part %q: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

// TestSanitizeAttachmentDisarmsABrowserUpload mirrors
// TestRedactContentMasksAnAIPrompt for the other content-rewriting modifier:
// composes with the verdict rather than replacing it, and the disarmed copy
// no longer carries the macro part that made it unsafe.
func TestSanitizeAttachmentDisarmsABrowserUpload(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-upload-sanitize", Version: 1, Enabled: true, Order: 10,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.BrowserUpload}},
				{Data: &policy.DataCondition{Detector: "macros_present"}},
			}},
			Action: policy.Action{Verdict: policy.Block, SanitizeAttachment: true},
		}},
		DefaultVerdict: policy.Log,
	})

	doc := buildMacroDoc(t)
	got, err := loop.Evaluate(collector.Observation{
		Channel:     collector.ChannelBrowserUpload,
		Operation:   collector.OpUpload,
		OccurredAt:  time.Now().UTC(),
		Object:      collector.Object{Path: "invoice.docm", Size: int64(len(doc))},
		Destination: collector.Destination{Kind: "external", Domain: "example.com"},
		Inline:      doc,
	})
	if err != nil {
		t.Fatal(err)
	}

	if got.Verdict != policy.Block {
		t.Fatalf("verdict = %q, want block -- sanitizing composes with the verdict, it does not replace it", got.Verdict)
	}
	if len(got.SanitizedContent) == 0 {
		t.Fatal("SanitizedContent is empty; the browser channel has nothing to send back")
	}
	if bytes.Contains(got.SanitizedContent, []byte("vbaProject.bin")) {
		t.Errorf("SanitizedContent still names the macro part it was supposed to strip")
	}
	r, err := zip.NewReader(bytes.NewReader(got.SanitizedContent), int64(len(got.SanitizedContent)))
	if err != nil {
		t.Fatalf("SanitizedContent is not a valid zip: %v", err)
	}
	for _, f := range r.File {
		if f.Name == "word/vbaProject.bin" {
			t.Errorf("SanitizedContent still carries the macro project part")
		}
	}
	if !got.Event.Verdict.Sanitized {
		t.Error("Event.Verdict.Sanitized = false, want true -- the wire event must say the attachment was actually disarmed")
	}
}

// TestSanitizeAttachmentIsInertWithoutInlineContent is
// TestRedactContentIsInertWithoutInlineContent's counterpart: a file already
// on disk has nowhere synchronous to send a disarmed copy back to, so a
// file-channel policy carrying SanitizeAttachment produces none.
func TestSanitizeAttachmentIsInertWithoutInlineContent(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-usb-sanitize", Version: 1, Enabled: true, Order: 10,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Data: &policy.DataCondition{Detector: "macros_present"}},
			}},
			Action: policy.Action{Verdict: policy.Block, SanitizeAttachment: true},
		}},
		DefaultVerdict: policy.Log,
	})

	doc := buildMacroDoc(t)
	path, size := writeFile(t, "invoice.docm", string(doc))
	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if got.Verdict != policy.Block {
		t.Fatalf("verdict = %q, want block", got.Verdict)
	}
	if len(got.SanitizedContent) != 0 {
		t.Errorf("SanitizedContent = %q, want empty for a file-based observation", got.SanitizedContent)
	}
	if got.Event.Verdict.Sanitized {
		t.Error("Event.Verdict.Sanitized = true, want false -- nothing was actually disarmed")
	}
}

// TestSanitizeAttachmentDoesNothingWithoutAMacro confirms the gate is
// cdr.Sanitize's own stripped signal, not merely "Sanitize did not error": a
// well-formed OOXML zip with no macro part present must not fabricate a
// rewrite, even though cdr.Sanitize succeeds and returns it unchanged.
func TestSanitizeAttachmentDoesNothingWithoutAMacro(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-upload-sanitize-clean", Version: 1, Enabled: true, Order: 10,
			Match:  policy.Condition{Channel: []policy.Channel{policy.BrowserUpload}},
			Action: policy.Action{Verdict: policy.Allow, SanitizeAttachment: true},
		}},
		DefaultVerdict: policy.Log,
	})

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("<w:document>no macro here</w:document>")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	doc := buf.Bytes()

	got, err := loop.Evaluate(collector.Observation{
		Channel:     collector.ChannelBrowserUpload,
		Operation:   collector.OpUpload,
		OccurredAt:  time.Now().UTC(),
		Object:      collector.Object{Path: "notes.docx", Size: int64(len(doc))},
		Destination: collector.Destination{Kind: "external", Domain: "example.com"},
		Inline:      doc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.SanitizedContent) != 0 {
		t.Errorf("SanitizedContent = %q, want empty for a document with nothing to strip", got.SanitizedContent)
	}
	if got.Event.Verdict.Sanitized {
		t.Error("Event.Verdict.Sanitized = true, want false -- the policy asked for sanitize_attachment but there was no macro to strip")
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

// TestKillSwitchStopsApplyingButKeepsReporting is ADR-0004 §4. Turning
// enforcement off has to leave the telemetry on: the incident that made someone
// throw the switch is the one still being investigated, and an agent that went
// quiet at the same moment would take the evidence with it.
func TestKillSwitchStopsApplyingButKeepsReporting(t *testing.T) {
	loop := decision.New(fixedBundle{blockRestrictedToUSB()}, decision.Options{
		Enforce: true, AgentVersion: "test", DeviceID: "dev-1",
	})
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	loop.SetSuppressed(true)
	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	if got.Applied || got.Event.Verdict.Enforced {
		t.Error("the kill switch did not stop the verdict being applied")
	}
	if got.Verdict != policy.Block {
		t.Errorf("verdict = %q, want block still computed while suppressed", got.Verdict)
	}
	if !got.Inspected {
		t.Error("suppression stopped content inspection; visibility must survive it")
	}
	if got.Event.Classification.Label == "" {
		t.Error("the event lost its classification while enforcement was off")
	}

	// And it is a switch, not a latch: flipping it back restores enforcement
	// without a restart or a policy redistribution.
	loop.SetSuppressed(false)
	after, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if !after.Applied {
		t.Error("enforcement did not resume after the kill switch was released")
	}
}

// --- Evidence capture -----------------------------------------------------

// captureBundle returns a bundle whose policy asks for redacted evidence.
func captureBundle(mode policy.EvidenceMode) *policy.Bundle {
	b := blockRestrictedToUSB()
	b.Policies[0].Action.CaptureEvidence = mode
	return b
}

// TestEvidenceIsOffUnlessAPolicyAsksForIt. Capture is a tenant decision a
// privacy reviewer signs off on, not a default.
func TestEvidenceIsOffUnlessAPolicyAsksForIt(t *testing.T) {
	loop := newLoop(blockRestrictedToUSB())
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Event.Evidence) != 0 {
		t.Errorf("evidence was captured without a policy asking: %s", got.Event.Evidence)
	}
}

// TestCapturedEvidenceIsMaskedNotTheIdentifier is the rule the whole feature
// rests on. UIDAI guidance makes retaining a full Aadhaar number a legal
// problem, not a preference, and the mask is what the detector produced so the
// raw value has no path off the endpoint at all.
func TestCapturedEvidenceIsMaskedNotTheIdentifier(t *testing.T) {
	aadhaar := synthAadhaar(t)
	loop := newLoop(captureBundle(policy.EvidenceRedacted))
	path, size := writeFile(t, "customers.csv", "aadhaar: "+aadhaar)

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Event.Evidence) == 0 {
		t.Fatal("a policy asked for evidence and none was captured")
	}

	blob := string(got.Event.Evidence)
	if strings.Contains(blob, aadhaar) {
		t.Fatalf("the identifier itself left the endpoint: %s", blob)
	}
	// Not even a long fragment of it.
	if strings.Contains(blob, aadhaar[:8]) {
		t.Fatalf("evidence carries an eight-digit prefix of the identifier: %s", blob)
	}

	var items []struct {
		Detector string `json:"detector"`
		Redacted string `json:"redacted"`
		Count    int    `json:"count"`
	}
	if err := json.Unmarshal(got.Event.Evidence, &items); err != nil {
		t.Fatalf("evidence is not the documented shape: %v (%s)", err, blob)
	}
	if len(items) == 0 || items[0].Detector != "aadhaar" {
		t.Fatalf("evidence = %+v, want an aadhaar entry", items)
	}
	if !strings.HasPrefix(items[0].Redacted, "XXXX") {
		t.Errorf("redacted = %q, want a masked value", items[0].Redacted)
	}
	if !strings.HasSuffix(items[0].Redacted, aadhaar[len(aadhaar)-4:]) {
		t.Errorf("redacted = %q, want the last four digits kept so an analyst can "+
			"correlate with a record they already hold", items[0].Redacted)
	}
}

// TestHashOnlyEvidenceKeepsNoPartOfAnyValue: the hash level (PRD 38) keeps
// which detectors matched, how often, and the hash of the content -- and
// not a mask, a suffix or any other fragment of what was found.
func TestHashOnlyEvidenceKeepsNoPartOfAnyValue(t *testing.T) {
	aadhaar := synthAadhaar(t)
	loop := newLoop(captureBundle(policy.EvidenceHash))
	path, size := writeFile(t, "customers.csv", "aadhaar: "+aadhaar)

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	blob := string(got.Event.Evidence)
	if blob == "" {
		t.Fatal("a policy asked for hash evidence and none was captured")
	}
	if strings.Contains(blob, aadhaar[len(aadhaar)-4:]) || strings.Contains(blob, "XXXX") ||
		strings.Contains(blob, "redacted") {
		t.Fatalf("hash-only evidence carries part of a value: %s", blob)
	}
	var items []struct {
		Detector      string `json:"detector"`
		Count         int    `json:"count"`
		ContentSHA256 string `json:"content_sha256"`
	}
	if err := json.Unmarshal(got.Event.Evidence, &items); err != nil {
		t.Fatalf("evidence is not the documented shape: %v (%s)", err, blob)
	}
	if len(items) == 0 || items[0].Detector != "aadhaar" || items[0].Count != 1 {
		t.Fatalf("evidence = %+v, want one aadhaar match", items)
	}
	if items[0].ContentSHA256 == "" || items[0].ContentSHA256 != got.Event.Object.SHA256 {
		t.Errorf("content hash = %q, want the event's own %q", items[0].ContentSHA256, got.Event.Object.SHA256)
	}
}

// TestEvidenceIsBoundedAndStable. A bulk export must not put four hundred masks
// on the uplink, and the same file must produce the same bytes twice or the
// server's deduplication stops working across a retry.
func TestEvidenceIsBoundedAndStable(t *testing.T) {
	var body strings.Builder
	body.WriteString("aadhaar,pan\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&body, "%s,ABCPE%04dF\n", synthAadhaar(t), 1000+i)
	}

	loop := newLoop(captureBundle(policy.EvidenceRedacted))
	path, size := writeFile(t, "bulk.csv", body.String())

	first, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}

	var items []map[string]any
	if err := json.Unmarshal(first.Event.Evidence, &items); err != nil {
		t.Fatal(err)
	}
	if len(items) > decision.MaxEvidenceItems {
		t.Errorf("evidence carries %d entries, want at most %d", len(items), decision.MaxEvidenceItems)
	}

	// One entry per detector with a count, not one per match.
	if len(items) > 4 {
		t.Errorf("evidence has %d entries for a file with two detector types; it should "+
			"group by detector rather than list every match", len(items))
	}

	second, err := newLoop(captureBundle(policy.EvidenceRedacted)).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Event.Evidence) != string(second.Event.Evidence) {
		t.Errorf("the same file produced different evidence bytes:\n %s\n %s",
			first.Event.Evidence, second.Event.Evidence)
	}
}

// --- The verdict cache ------------------------------------------------------

// blockRestrictedToPersonalDomains is the browser-upload shape of the canonical
// policy: the same file may go to the corporate tenant and must not go anywhere
// else.
func blockRestrictedToPersonalDomains() *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-web", Version: 1, Name: "block-personal-upload", Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
				{Not: &policy.Condition{
					Destination: &policy.DestinationSel{Domains: []string{"*.alpha-bank.example"}},
				}},
			}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

func uploadTo(path string, size int64, domain string) collector.Observation {
	return collector.Observation{
		Channel:    collector.ChannelBrowserUpload,
		Operation:  collector.OpUpload,
		OccurredAt: time.Now().UTC(),
		Actor:      collector.Actor{User: "samiran@bank.example", Process: "chrome.exe"},
		Object:     collector.Object{Path: path, Size: size},
		Destination: collector.Destination{
			Kind: "personal", Domain: domain,
		},
	}
}

// TestTheCacheDoesNotServeOneDestinationsVerdictToAnother.
//
// The verdict cache is keyed on what determines a verdict. Destination *kind*
// is not enough: a policy that permits an upload to the corporate tenant and
// blocks the same bytes to a personal account differs only by domain, and a key
// that ignores the domain hands the second upload the first one's "allow".
//
// This is the exact shape of a real exfiltration: upload to the corporate
// SharePoint, then upload the identical file to personal webmail.
func TestTheCacheDoesNotServeOneDestinationsVerdictToAnother(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "customers.csv")
	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	size := int64(len(body))

	loop := newLoop(blockRestrictedToPersonalDomains())

	allowed, err := loop.Evaluate(uploadTo(path, size, "files.alpha-bank.example"))
	if err != nil {
		t.Fatal(err)
	}
	if allowed.Verdict == policy.Block {
		t.Fatalf("upload to the corporate domain was blocked (%s); this test needs it allowed",
			allowed.Verdict)
	}

	// Same bytes, same channel, same destination kind. Only the domain differs,
	// and the policy turns on exactly that.
	blocked, err := loop.Evaluate(uploadTo(path, size, "mail.personal.example"))
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Verdict != policy.Block {
		t.Fatalf("upload of the same file to a personal domain was %q, want block — "+
			"the cached verdict for the corporate domain was served to it",
			blocked.Verdict)
	}
}

// --- What "enforced" means --------------------------------------------------

// bundleWith builds a one-rule bundle whose action is the given verdict.
func bundleWith(verdict policy.Verdict, message string) *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-1", Version: 1, Name: "customer-data", Enabled: true, Order: 100,
			Match: policy.Condition{Data: &policy.DataCondition{
				Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8,
			}},
			Action: policy.Action{
				Verdict: verdict, CreateIncident: true,
				Message: message, NotifyUser: message != "",
			},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

func enforcingLoop(bundle *policy.Bundle) *decision.Loop {
	return decision.New(fixedBundle{bundle}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1",
		DefaultUser: "samiran@bank.example", Enforce: true,
		Now: func() time.Time { return time.Now().UTC() },
	})
}

func sensitiveFile(t *testing.T) (string, int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "customers.csv")
	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, int64(len(body))
}

// TestTheAuthorsMessageReachesTheResult. Written in the console, validated,
// compiled into the signed bundle, distributed, read by the evaluator -- and it
// used to stop here, because Result had nowhere to put it. A warn policy was a
// log policy with a different word in the console.
func TestTheAuthorsMessageReachesTheResult(t *testing.T) {
	const authored = "Use the secure portal for customer extracts."
	path, size := sensitiveFile(t)

	got, err := enforcingLoop(bundleWith(policy.Warn, authored)).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Warn {
		t.Fatalf("verdict = %q, want warn", got.Verdict)
	}
	if got.Message != authored {
		t.Errorf("message = %q, want the author's own words %q", got.Message, authored)
	}
	if !got.NotifyUser {
		t.Error("the policy asked for the user to be notified and the result says otherwise")
	}
}

// TestWarnIsNeverReportedAsEnforced. Enforced means the operation was stopped.
// Warn does not stop anything -- it says something and the file goes anyway --
// so reporting it as enforced tells a reviewer the opposite of what happened.
func TestWarnIsNeverReportedAsEnforced(t *testing.T) {
	path, size := sensitiveFile(t)

	got, err := enforcingLoop(bundleWith(policy.Warn, "careful")).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Applied {
		t.Fatal("a warn was reported as enforced; the file was not stopped")
	}
	if got.Event.Verdict.Enforced {
		t.Error("the event says enforced for a warn")
	}
}

// Justify is enforced only when the user declined. If they gave a reason, the
// control ran, the data moved, and "enforced" would be false in every sense
// that matters to somebody reading the record afterwards.
func TestJustifyIsEnforcedOnlyWhenDeclined(t *testing.T) {
	path, size := sensitiveFile(t)
	loop := enforcingLoop(bundleWith(policy.Justify, "why do you need this?"))

	justified := usbCopy(path, size)
	justified.Justification = "CHG-4417, reconciliation"
	got, err := loop.Evaluate(justified)
	if err != nil {
		t.Fatal(err)
	}
	if got.Applied {
		t.Error("an upload that was justified and permitted is reported as enforced")
	}
	if got.Event.Verdict.Justification != justified.Justification {
		t.Errorf("the event lost the justification: %q", got.Event.Verdict.Justification)
	}

	declined := usbCopy(path, size)
	declined.Declined = true
	got, err = loop.Evaluate(declined)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Applied {
		t.Error("the user refused to give a reason, the operation was stopped, and the " +
			"event does not say it was enforced")
	}
	if !got.Event.Verdict.Declined {
		t.Error("the event does not record that they were asked and refused")
	}
}

// Block is unchanged, so the three tests above are about warn and justify
// rather than about enforcement having quietly stopped working.
func TestBlockIsStillEnforced(t *testing.T) {
	path, size := sensitiveFile(t)
	got, err := enforcingLoop(bundleWith(policy.Block, "")).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Applied {
		t.Fatal("a block in enforce mode was not applied")
	}
}

// --- USB device identity --------------------------------------------------

// A policy naming approved USB vendors has to actually match.
//
// policy.DestinationSel has carried usb_vids, usb_pids and serials since the
// policy model was written, and the evaluator has always compared against them.
// The agent had nowhere to carry a vendor or product id — collector.Destination
// had only Kind, Volume, Serial, Domain and Path — so the decision loop built a
// policy.Destination with USBVID and USBPID left empty and every such policy
// compared against "".
//
// An administrator could therefore write "block copies to any USB device that is
// not from our approved vendor", save it, watch it compile, sign, and distribute
// to the fleet, and it would never fire. Nothing anywhere said so. It is the
// highest-demand channel in the product.
func usbBundle(vids, pids, serials []string) *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-usb-vendor", Version: 1, Name: "approved-devices-only",
			Enabled: true, Order: 100,
			Match: policy.Condition{
				Destination: &policy.DestinationSel{
					USBVIDs: vids, USBPIDs: pids, Serials: serials,
				},
			},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

// A file copied to a stick, which is the case enforcement exists for.
//
// Not the mount event, deliberately. A bare mount carries no content, and the
// loop's cheap filters drop a zero-byte observation before policy runs — so a
// policy about attaching an unapproved device fires on the first file written to
// it rather than on the attachment. Worth knowing; see the note in the roadmap.
func usbObservation(vid, pid, serial string) collector.Observation {
	return collector.Observation{
		Channel:    collector.ChannelUSB,
		Operation:  collector.OpCopy,
		OccurredAt: time.Now().UTC(),
		Object:     collector.Object{Path: `E:\customers.csv`, Size: 64},
		Inline:     []byte("some ordinary spreadsheet content"),
		Destination: collector.Destination{
			Kind: "removable", Volume: "E:",
			Serial: serial, USBVID: vid, USBPID: pid,
		},
	}
}

func TestAPolicyNamingAUSBVendorMatches(t *testing.T) {
	loop := newLoop(usbBundle([]string{"0781"}, nil, nil))

	got, err := loop.Evaluate(usbObservation("0781", "5583", "4C530001"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict != policy.Block {
		t.Fatalf("verdict %s, want block: a policy naming a USB vendor did not fire, "+
			"which is what it did silently from the day the selector was added",
			got.Verdict)
	}
}

func TestAPolicyNamingAUSBProductMatches(t *testing.T) {
	loop := newLoop(usbBundle(nil, []string{"5583"}, nil))

	got, err := loop.Evaluate(usbObservation("0781", "5583", "4C530001"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict != policy.Block {
		t.Fatalf("verdict %s, want block", got.Verdict)
	}
}

// And a device from another vendor is not caught by it, or the selector would
// be an expensive way to write "block all USB".
func TestADeviceFromAnotherVendorIsNotMatched(t *testing.T) {
	loop := newLoop(usbBundle([]string{"0781"}, nil, nil))

	got, err := loop.Evaluate(usbObservation("090c", "1000", "AA11"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict == policy.Block {
		t.Fatal("a policy for one vendor blocked a device from another")
	}
}

// Vendor ids are compared without regard to case. Windows writes them
// uppercase, every datasheet writes them lowercase, and an administrator will
// type whichever they were looking at.
func TestVendorMatchingIsCaseInsensitive(t *testing.T) {
	loop := newLoop(usbBundle([]string{"0ABC"}, nil, nil))

	got, err := loop.Evaluate(usbObservation("0abc", "1234", "S1"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict != policy.Block {
		t.Fatalf("verdict %s: a vendor id typed in the other case did not match",
			got.Verdict)
	}
}

// A device that reports no identity at all must not match a selector that names
// specific devices. Matching empty against empty would turn "only these
// approved devices" into "everything", on exactly the devices least likely to
// be approved — the cheap ones that omit the serial descriptor.
func TestADeviceWithNoIdentityDoesNotMatchASelector(t *testing.T) {
	loop := newLoop(usbBundle([]string{"0781"}, []string{"5583"}, []string{"4C530001"}))

	got, err := loop.Evaluate(usbObservation("", "", ""))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict == policy.Block {
		t.Fatal("an unidentified device matched a selector naming specific devices")
	}
}

// The identity is reported, not only matched on.
//
// The endpoint used the vendor and product to reach a verdict and then built an
// outgoing event that left both empty, even though protocol.Destination has
// carried the fields since the protocol was written. The console and the SIEM
// therefore saw "a removable device" for every copy in the fleet, and an
// investigator asking whether it was the issued IronKey or something somebody
// brought in had no way to tell.
func TestTheReportedEventCarriesTheDeviceIdentity(t *testing.T) {
	loop := newLoop(usbBundle([]string{"0781"}, nil, nil))

	got, err := loop.Evaluate(usbObservation("0781", "5583", "4C530001"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	dest := got.Event.Destination
	if dest.VID != "0781" || dest.PID != "5583" {
		t.Errorf("reported vendor/product = %q/%q, want 0781/5583 — the endpoint "+
			"matched on an identity it then declined to report", dest.VID, dest.PID)
	}
	if dest.Serial != "4C530001" {
		t.Errorf("reported serial = %q", dest.Serial)
	}
	if dest.Kind != "removable" {
		t.Errorf("reported kind = %q", dest.Kind)
	}
}

// TestAReadOnlyUSBPolicyLetsReadsThroughAndBlocksWrites is the "granular
// device-control mode" docs/features/02-data-channels.md names as missing:
// a USB drive read from but not written to, so a contractor's own reference
// files still work while nothing leaves that way. Proven through the whole
// decision loop, not just the evaluator in isolation, because the gap this
// closes was that obs.Operation never reached policy.Input at all.
func TestAReadOnlyUSBPolicyLetsReadsThroughAndBlocksWrites(t *testing.T) {
	bundle := &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{
			{
				ID: "pol-usb-write", Version: 1, Name: "block-usb-writes",
				Enabled: true, Order: 100,
				Match: policy.Condition{All: []policy.Condition{
					{Channel: []policy.Channel{policy.USB}},
					{Operation: []string{"file_copy", "create", "modify", "rename", "delete"}},
				}},
				Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
			},
			{
				ID: "pol-usb-read", Version: 1, Name: "allow-usb-reads",
				Enabled: true, Order: 200,
				Match: policy.Condition{All: []policy.Condition{
					{Channel: []policy.Channel{policy.USB}},
					{Operation: []string{"read"}},
				}},
				Action: policy.Action{Verdict: policy.Allow},
			},
		},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
	loop := newLoop(bundle)

	write := usbObservation("0781", "5583", "4C530001")
	write.Operation = collector.OpCopy
	got, err := loop.Evaluate(write)
	if err != nil {
		t.Fatalf("evaluate write: %v", err)
	}
	if got.Verdict != policy.Block {
		t.Errorf("write verdict = %s, want block", got.Verdict)
	}

	read := usbObservation("0781", "5583", "4C530001")
	read.Operation = collector.OpRead
	got, err = loop.Evaluate(read)
	if err != nil {
		t.Fatalf("evaluate read: %v", err)
	}
	if got.Verdict != policy.Allow {
		t.Errorf("read verdict = %s, want allow -- a read-only device policy must "+
			"let reads through even though the write rule above matches the same "+
			"channel and the same device", got.Verdict)
	}
}

// A device that reported no serial still reports a vendor. This is the common
// case, not an edge one: the USB serial string descriptor is optional and the
// controllers that omit it are exactly the ones nobody bought through
// procurement.
func TestADeviceWithNoSerialStillReportsItsVendor(t *testing.T) {
	loop := newLoop(usbBundle([]string{"0781"}, nil, nil))

	got, err := loop.Evaluate(usbObservation("0781", "5583", ""))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Event.Destination.VID != "0781" {
		t.Fatalf("the vendor was dropped along with the absent serial: %+v",
			got.Event.Destination)
	}
}

// The endpoint reports its own operating system.
//
// `device.os` has been in the policy model and compared on by the evaluator
// since it was written, and the decision loop built an Input with OS empty --
// so "apply this rule only on Windows", the ordinary way to scope a rule in a
// mixed fleet, matched no endpoint anywhere.
func TestAPolicyScopedToThisOperatingSystemFires(t *testing.T) {
	osOnly := &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-os", Version: 1, Name: "this-os-only",
			Enabled: true, Order: 100,
			Match:  policy.Condition{Device: &policy.DeviceSel{OS: []string{runtime.GOOS}}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}

	loop := newLoop(osOnly)
	got, err := loop.Evaluate(usbObservation("0781", "5583", "4C530001"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict != policy.Block {
		t.Fatalf("verdict %s, want block: the loop reported no operating system, so a "+
			"rule naming this one could not fire", got.Verdict)
	}
}

// And it reports the real one, not a plausible constant. A loop hard-coding
// "windows" would pass the test above on this machine and mis-scope every rule
// on every other platform.
func TestTheReportedOperatingSystemIsThisMachines(t *testing.T) {
	other := "linux"
	if runtime.GOOS == "linux" {
		other = "windows"
	}
	wrongOS := &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-os", Version: 1, Name: "other-os-only",
			Enabled: true, Order: 100,
			Match:  policy.Condition{Device: &policy.DeviceSel{OS: []string{other}}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}

	loop := newLoop(wrongOS)
	got, err := loop.Evaluate(usbObservation("0781", "5583", "4C530001"))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got.Verdict == policy.Block {
		t.Fatalf("a rule scoped to %s fired on %s", other, runtime.GOOS)
	}
}

// TestACustomTenantLabelFromTheBundleRaisesTheLabel: the tenant-defined-
// label-hierarchy feature's agent-side half. A label the tenant configured
// (carried down in policy.Bundle.Labels) must be recognised by a
// <path>.dlplabel sidecar the same way a built-in label already is --
// detection.Label's own doc comment has always promised this, and until
// LabelFloorIn existed, nothing kept it.
func TestACustomTenantLabelFromTheBundleRaisesTheLabel(t *testing.T) {
	secret := detection.Label{Name: "SECRET", Rank: 5}
	loop := newLoop(&policy.Bundle{
		Version:        1,
		Labels:         []detection.Label{secret},
		DefaultVerdict: policy.Log,
	})

	path, size := writeFile(t, "plans.docx", "nothing any detector would flag")
	if err := detection.SetLabelFloor(path, secret); err != nil {
		t.Fatal(err)
	}

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Event.Classification.Label != "SECRET" {
		t.Errorf("label = %q, want SECRET", got.Event.Classification.Label)
	}
	if !got.Event.Classification.UserApplied {
		t.Error("UserApplied = false, want true -- the label came from the floor, not a detector")
	}
}

// TestACustomTenantLabelNotInTheBundleIsNotRecognised: a sidecar naming a
// label the current bundle does not carry (removed, or from a different
// tenant's configuration) must fail the same quiet way a typo does --
// LabelFloorIn's own contract -- not raise an unbounded rank.
func TestACustomTenantLabelNotInTheBundleIsNotRecognised(t *testing.T) {
	loop := newLoop(&policy.Bundle{
		Version:        1,
		DefaultVerdict: policy.Log,
	})

	path, size := writeFile(t, "plans.docx", "nothing any detector would flag")
	if err := os.WriteFile(path+detection.LabelFloorExt, []byte("SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Event.Classification.UserApplied {
		t.Error("UserApplied = true for a label not carried by the current bundle")
	}
}

// A test word next to a card number used to hide it from an AI prompt or a
// web upload -- text the user writes themselves -- while still suppressing the
// same line in a file, where fixtures full of sample numbers are the norm.
func TestATestWordDoesNotHideAnIdentifierTheUserIsSending(t *testing.T) {
	l := newLoop(bundleWith(policy.Block, ""))
	text := "for example my aadhaar is " + synthAadhaar(t)

	for _, ch := range []string{collector.ChannelAIPrompt, collector.ChannelBrowserUpload} {
		res, err := l.Evaluate(collector.Observation{
			Channel: ch, OccurredAt: time.Now().UTC(),
			Destination: collector.Destination{Kind: "external", Domain: "chatgpt.com"},
			Inline:      []byte(text),
		})
		if err != nil {
			t.Fatalf("%s: evaluate: %v", ch, err)
		}
		if res.Verdict != policy.Block {
			t.Errorf("%s: verdict = %q, want block — \"for example\" hid the identifier", ch, res.Verdict)
		}
	}

	res, err := l.Evaluate(collector.Observation{
		Channel: collector.ChannelClipboard, Operation: collector.OpCopyOut,
		OccurredAt: time.Now().UTC(), Destination: collector.Destination{Kind: "internal"},
		Inline: []byte(text),
	})
	if err != nil {
		t.Fatalf("clipboard: evaluate: %v", err)
	}
	if res.Verdict == policy.Block {
		t.Error("clipboard: a test-word line was blocked; the test-data rule should still apply off the authored channels")
	}
}

// --- Inside documents ------------------------------------------------------

// zipBytes builds an archive from name -> content pairs.
func zipBytes(t *testing.T, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i+1 < len(files); i += 2 {
		f, err := w.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// customerWorkbook is an .xlsx with an Aadhaar number in a cell. Inside the
// file the number is deflated XML; before extraction no detector saw it.
func customerWorkbook(t *testing.T, aadhaar string) []byte {
	return zipBytes(t,
		"[Content_Types].xml", `<Types/>`,
		"xl/sharedStrings.xml", `<sst><si><t>name</t></si><si><t>aadhaar</t></si><si><t>A Sharma</t></si><si><t>`+aadhaar+`</t></si></sst>`,
		"xl/worksheets/sheet1.xml", `<worksheet><sheetData>`+
			`<row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>`+
			`<row><c t="s"><v>2</v></c><c t="s"><v>3</v></c></row>`+
			`</sheetData></worksheet>`,
	)
}

func TestARestrictedSpreadsheetToUSBIsBlocked(t *testing.T) {
	// Before extraction this file was labelled INTERNAL and only logged: the
	// number sits inside the workbook's XML parts, which the detectors never
	// saw as text. (Whether deflate happens to emit a short part as literal
	// bytes varies by Go release, so the fixture is not asserted on that.)
	book := customerWorkbook(t, synthAadhaar(t))
	path, size := writeFile(t, "customers.xlsx", string(book))

	got, err := newLoop(blockRestrictedToUSB()).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block || got.Event.Classification.Label != "RESTRICTED" {
		t.Errorf("verdict %q label %q, want block and RESTRICTED for an Aadhaar number in a spreadsheet",
			got.Verdict, got.Event.Classification.Label)
	}
}

func TestAZipOfCustomerRecordsToUSBIsBlocked(t *testing.T) {
	archive := zipBytes(t,
		"export/readme.txt", "monthly export",
		"export/customers.xlsx", string(customerWorkbook(t, synthAadhaar(t))),
	)
	path, size := writeFile(t, "export.zip", string(archive))

	got, err := newLoop(blockRestrictedToUSB()).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block {
		t.Errorf("verdict %q, want block for an Aadhaar number in a spreadsheet inside a zip", got.Verdict)
	}
}

// Redaction rewrites content by position. For a document the positions are
// in the extracted text, not the file, so a "redacted" copy would replace a
// Word upload with plain text. It is not offered; the verdict still stands.
func TestRedactionIsNotAppliedToAnExtractedDocument(t *testing.T) {
	doc := zipBytes(t,
		"[Content_Types].xml", `<Types/>`,
		"word/document.xml", `<w:document xmlns:w="w"><w:p><w:r><w:t>Aadhaar `+synthAadhaar(t)+`</w:t></w:r></w:p></w:document>`,
	)
	loop := newLoop(&policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-redact", Version: 1, Name: "redact", Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.BrowserUpload}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1}},
			}},
			Action: policy.Action{Verdict: policy.Warn, RedactContent: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	})
	got, err := loop.Evaluate(collector.Observation{
		Channel: collector.ChannelBrowserUpload, Operation: collector.OpUpload,
		OccurredAt: time.Now().UTC(),
		Actor:      collector.Actor{User: "samiran@bank.example"},
		Object:     collector.Object{Path: "kyc.docx", Size: int64(len(doc))},
		Inline:     doc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Warn {
		t.Errorf("verdict %q, want warn: the Aadhaar number inside the document was not seen", got.Verdict)
	}
	if got.RedactedContent != "" {
		t.Errorf("a plain-text redaction was produced for a .docx upload: %q", got.RedactedContent)
	}
}

// --- an organisation's own detectors ------------------------------------------

// A tenant's keyword detector arrives in the signed bundle and is matched
// like a built-in: a term sheet naming the code-named deal is restricted and
// stopped at the USB port.
func TestATenantKeywordDetectorFromTheBundleDecides(t *testing.T) {
	bundle := &policy.Bundle{
		Version: 1,
		CustomDetectors: []detection.PatternSpec{{
			ID: "custom_project_falcon", Keywords: []string{"Project Falcon"},
			Redact: detection.RedactAll, Label: "RESTRICTED",
		}},
		Policies: []policy.Policy{{
			ID: "pol-falcon", Version: 1, Name: "falcon", Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Data: &policy.DataCondition{Detector: "custom_project_falcon", MinCount: 1}},
			}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log, FailOpen: true,
	}
	path, size := writeFile(t, "termsheet.txt", "Draft term sheet -- Project Falcon, valuation to follow.\n")
	got, err := newLoop(bundle).Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block || got.Event.Classification.Label != "RESTRICTED" {
		t.Errorf("verdict %q label %q, want block and RESTRICTED from the tenant's own detector",
			got.Verdict, got.Event.Classification.Label)
	}
}
