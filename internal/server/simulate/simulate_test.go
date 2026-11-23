package simulate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/simulate"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

type harness struct {
	env    *storetest.Env
	svc    *simulate.Service
	ingest *ingest.Service
	tenant store.Tenant
	device tenancy.Device
	now    time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	env := storetest.Start(t)

	h := &harness{env: env, now: time.Now().UTC()}
	h.svc = simulate.New(env.DB, func() time.Time { return h.now })
	h.ingest = ingest.New(env.DB, func() time.Time { return h.now }, metrics.New())
	h.tenant = env.NewTenant(t, "alpha-bank")

	device, err := env.DB.EnrollDevice(t.Context(), store.Device{
		TenantID: h.tenant.ID, MachineID: "MACHINE-1",
		Hostname: "laptop-1", OS: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.device = tenancy.Device{TenantID: h.tenant.ID, DeviceID: device.ID}
	return h
}

// record ingests n events, which is how they get into the shape a replay reads.
// Going through ingest rather than inserting rows keeps the test honest: a
// simulation that only works on hand-written fixtures proves nothing.
func (h *harness) record(t *testing.T, n int, mutate func(*protocol.Event)) {
	t.Helper()

	batch := protocol.EventBatch{}
	for i := 0; i < n; i++ {
		id, _ := uuid.NewV7()
		ev := protocol.Event{
			Schema: protocol.Schema, EventID: id.String(),
			OccurredAt: h.now.Add(-time.Duration(i+1) * time.Minute),
			Channel:    "usb", Operation: "file_copy",
			Actor:          protocol.Actor{User: "priya@alpha.example", Process: "explorer.exe"},
			Object:         protocol.Object{Path: `C:\Data\Customers.xlsx`, Size: 1024},
			Destination:    protocol.Destination{Kind: "removable"},
			Classification: protocol.Classification{Label: "RESTRICTED", Confidence: 0.94},
			Matches:        []protocol.MatchSummary{{Detector: "aadhaar", Count: 412, Confidence: 0.95}},
			Verdict:        protocol.VerdictSummary{Action: "log"},
			Agent:          protocol.AgentInfo{Version: "1.0.0", Mode: "monitor"},
		}
		if mutate != nil {
			mutate(&ev)
		}
		batch.Events = append(batch.Events, ev)
	}

	ack, err := h.ingest.Ingest(t.Context(), h.device, batch)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if len(ack.Accepted) != n {
		t.Fatalf("accepted %d of %d events: %+v", len(ack.Accepted), n, ack.Rejected)
	}
}

func blockAadhaar() policy.Policy {
	return policy.Policy{
		Name: "block-aadhaar", Severity: "high",
		Match: policy.Condition{Data: &policy.DataCondition{
			Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8,
		}},
		Action: policy.Action{Verdict: policy.Block},
	}
}

// --- The core promise -----------------------------------------------------

func TestSimulationCountsWhatWouldMatch(t *testing.T) {
	h := newHarness(t)
	h.record(t, 12, nil)

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatalf("simulate: %v", err)
	}

	if result.Evaluated != 12 {
		t.Errorf("evaluated %d, want 12", result.Evaluated)
	}
	if result.Matched != 12 {
		t.Errorf("matched %d, want all 12", result.Matched)
	}
	if result.ByVerdict["block"] != 12 {
		t.Errorf("block count = %d, want 12", result.ByVerdict["block"])
	}
	if len(result.Samples) == 0 {
		t.Error("no sample events were returned")
	}
}

// TestNewlyBlockedIsTheNumberThatMatters: an admin about to enable a rule needs
// to know how many operations it would newly stop, not how many it matches.
// Events that were already blocked are not new pain.
func TestNewlyBlockedCountsOnlyChanges(t *testing.T) {
	h := newHarness(t)
	h.record(t, 5, nil) // recorded as "log"
	h.record(t, 3, func(e *protocol.Event) { e.Verdict.Action = "block" })

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}

	if result.Matched != 8 {
		t.Fatalf("matched %d, want 8", result.Matched)
	}
	if result.NewlyBlocked != 5 {
		t.Errorf("newly blocked = %d, want 5 — the three already blocked are not new", result.NewlyBlocked)
	}
}

func TestNonMatchingPolicyReportsNothing(t *testing.T) {
	h := newHarness(t)
	h.record(t, 10, nil)

	quiet := policy.Policy{
		Name:   "print-only",
		Match:  policy.Condition{Channel: []policy.Channel{policy.Print}},
		Action: policy.Action{Verdict: policy.Block},
	}

	result, err := h.svc.Run(t.Context(), h.tenant.ID, quiet, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Matched != 0 {
		t.Errorf("matched %d, want 0 — no print events exist", result.Matched)
	}
	if result.Evaluated != 10 {
		t.Errorf("evaluated %d, want 10 — it should still have replayed everything", result.Evaluated)
	}
}

// TestSimulationDistinguishesOperations proves the whole real path for
// docs/features/02-data-channels.md's "Granular device-control modes" gap:
// events.operation reaches ReplayEvents, ReplayEvents fills policy.Input.Operation,
// and the evaluator's Operation selector actually reads it -- not just that
// the evaluator's own unit tests pass in isolation.
func TestSimulationDistinguishesOperations(t *testing.T) {
	h := newHarness(t)
	h.record(t, 4, func(e *protocol.Event) { e.Operation = "read" })
	h.record(t, 6, func(e *protocol.Event) { e.Operation = "file_copy" })

	readOnly := policy.Policy{
		Name:   "flag-reads",
		Match:  policy.Condition{Operation: []string{"read"}},
		Action: policy.Action{Verdict: policy.Warn},
	}

	result, err := h.svc.Run(t.Context(), h.tenant.ID, readOnly, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Evaluated != 10 {
		t.Fatalf("evaluated %d, want 10", result.Evaluated)
	}
	if result.Matched != 4 {
		t.Errorf("matched %d, want 4 -- only the read-operation events", result.Matched)
	}
	if result.ByVerdict["warn"] != 4 {
		t.Errorf("warn count = %d, want 4", result.ByVerdict["warn"])
	}
}

// TestBlastRadiusIsReported: "this would have blocked 400 operations" reads
// very differently from "across 1 user" or "across 90 users".
func TestBlastRadiusIsReported(t *testing.T) {
	h := newHarness(t)
	h.record(t, 4, func(e *protocol.Event) { e.Actor.User = "priya@alpha.example" })
	h.record(t, 4, func(e *protocol.Event) { e.Actor.User = "rahul@alpha.example" })

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.AffectedUsers != 2 {
		t.Errorf("affected users = %d, want 2", result.AffectedUsers)
	}
	if result.AffectedDevices != 1 {
		t.Errorf("affected devices = %d, want 1", result.AffectedDevices)
	}
}

// --- Fidelity to the endpoint ---------------------------------------------

// TestSimulationAgreesWithTheEvaluator is the property the whole feature rests
// on. If the simulator and the agent could disagree, the simulator is worse
// than useless -- an admin would enable a rule the console told them was safe.
//
// Rather than asserting a hardcoded expectation, this replays the same inputs
// through policy.Evaluate directly and requires the two to match.
func TestSimulationAgreesWithTheEvaluator(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()

	h.record(t, 6, nil)
	h.record(t, 4, func(e *protocol.Event) {
		e.Channel = "print"
		e.Destination.Kind = "printer"
		e.Classification.Label = "CONFIDENTIAL"
	})

	candidate := blockAadhaar()
	result, err := h.svc.Run(ctx, h.tenant.ID, candidate, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Independently evaluate the same replayed inputs.
	events, err := h.env.DB.ReplayEvents(ctx, h.tenant.ID, h.now.Add(-store.ReplayWindow), 0)
	if err != nil {
		t.Fatal(err)
	}

	candidate.Enabled = true
	candidate.ID = "candidate"
	bundle := &policy.Bundle{
		Version: 1, Policies: []policy.Policy{candidate},
		DefaultVerdict: policy.Log, FailOpen: true,
	}

	expected := 0
	for _, e := range events {
		if policy.Evaluate(bundle, e.Input).Matched {
			expected++
		}
	}

	if result.Matched != expected {
		t.Errorf("simulation reported %d matches, the evaluator produces %d — the simulator does not agree with the endpoint",
			result.Matched, expected)
	}
}

// TestBundleSimulationUsesTheStrictestMatch: what the fleet enforces is the
// whole set with the strictest matching verdict taken, so an earlier allow
// does not shadow a later block -- the preview must agree with the agent.
func TestBundleSimulationUsesTheStrictestMatch(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	h.record(t, 5, nil)

	// An allow that runs first. Under strictest-wins it no longer shadows the
	// block behind it: the bundle preview must say what the fleet will do.
	allow, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: "allow-kyc-team", Enabled: true, EvalOrder: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, allow.ID, policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: policy.Allow},
	}, nil); err != nil {
		t.Fatal(err)
	}

	block, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: "block-aadhaar", Enabled: true, EvalOrder: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, block.ID, policy.PolicyDocument{
		Match: policy.Condition{Data: &policy.DataCondition{
			Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8,
		}},
		Action: policy.Action{Verdict: policy.Block},
	}, nil); err != nil {
		t.Fatal(err)
	}

	result, err := h.svc.RunBundle(ctx, h.tenant.ID, 0)
	if err != nil {
		t.Fatalf("simulate bundle: %v", err)
	}

	if result.ByVerdict["block"] != 5 {
		t.Errorf("block count = %d, want 5 -- the stricter block wins over the earlier allow", result.ByVerdict["block"])
	}
	if result.ByVerdict["allow"] != 0 {
		t.Errorf("allow count = %d, want 0", result.ByVerdict["allow"])
	}

	// Put in simulate, the same rule blocks nothing in the preview, because
	// it will block nothing on devices.
	if _, err := h.env.DB.SetPolicyStage(ctx, h.tenant.ID, block.ID, "simulate", time.Now()); err != nil {
		t.Fatal(err)
	}
	staged, err := h.svc.RunBundle(ctx, h.tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if staged.ByVerdict["block"] != 0 || staged.ByVerdict["log"] != 5 {
		t.Errorf("in simulate: block %d log %d, want 0 and 5", staged.ByVerdict["block"], staged.ByVerdict["log"])
	}

	// The same block rule on its own matches the same five.
	alone, err := h.svc.Run(ctx, h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if alone.Matched != 5 {
		t.Errorf("in isolation the rule matched %d, want 5", alone.Matched)
	}
}

func TestBundleSimulationNeedsAPolicy(t *testing.T) {
	h := newHarness(t)

	if _, err := h.svc.RunBundle(t.Context(), h.tenant.ID, 0); !errors.Is(err, simulate.ErrNoPolicy) {
		t.Errorf("err = %v, want ErrNoPolicy", err)
	}
}

// --- Windows and limits ---------------------------------------------------

func TestEventsOutsideTheWindowAreNotReplayed(t *testing.T) {
	h := newHarness(t)
	h.record(t, 3, nil)
	h.record(t, 4, func(e *protocol.Event) {
		e.OccurredAt = h.now.Add(-20 * 24 * time.Hour) // older than the 14-day window
	})

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Evaluated != 3 {
		t.Errorf("evaluated %d, want 3 — older events are outside the window", result.Evaluated)
	}
}

func TestNarrowerWindowIsHonoured(t *testing.T) {
	h := newHarness(t)
	h.record(t, 2, nil) // minutes ago
	h.record(t, 5, func(e *protocol.Event) {
		e.OccurredAt = h.now.Add(-5 * 24 * time.Hour)
	})

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if result.Evaluated != 2 {
		t.Errorf("evaluated %d, want 2 within a one-day window", result.Evaluated)
	}
}

// TestAvailableReportsTheFullCount: when a replay is capped, the console has to
// say the result is a sample rather than presenting a partial answer as
// complete.
func TestAvailableReportsTheFullCount(t *testing.T) {
	h := newHarness(t)
	h.record(t, 9, nil)

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Available != 9 {
		t.Errorf("available = %d, want 9", result.Available)
	}
	if result.Evaluated > result.Available {
		t.Error("evaluated more events than exist")
	}
}

func TestSamplesAreBounded(t *testing.T) {
	h := newHarness(t)
	h.record(t, simulate.MaxSamples+15, nil)

	result, err := h.svc.Run(t.Context(), h.tenant.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Samples) > simulate.MaxSamples {
		t.Errorf("returned %d samples, want at most %d", len(result.Samples), simulate.MaxSamples)
	}
	if result.Matched <= len(result.Samples) {
		t.Error("the sample cap did not actually bite in this test")
	}
}

// --- Isolation ------------------------------------------------------------

// TestSimulationIsTenantScoped: a simulation reads another tenant's event
// history if the replay is not scoped, which would leak file paths and
// usernames through a feature nobody thinks of as a read path.
func TestSimulationIsTenantScoped(t *testing.T) {
	h := newHarness(t)
	h.record(t, 7, nil)

	other := h.env.NewTenant(t, "beta-nbfc")
	result, err := h.svc.Run(t.Context(), other.ID, blockAadhaar(), 0)
	if err != nil {
		t.Fatal(err)
	}

	if result.Evaluated != 0 {
		t.Errorf("tenant B replayed %d of tenant A's events", result.Evaluated)
	}
	if result.Matched != 0 || len(result.Samples) != 0 {
		t.Error("tenant B saw tenant A's events in a simulation")
	}
}

func TestReplayRebuildsDetectorResults(t *testing.T) {
	h := newHarness(t)
	h.record(t, 1, nil)

	events, err := h.env.DB.ReplayEvents(context.Background(), h.tenant.ID,
		h.now.Add(-store.ReplayWindow), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("replayed %d events, want 1", len(events))
	}

	input := events[0].Input
	if input.Counts["aadhaar"] != 412 {
		t.Errorf("aadhaar count = %d, want 412", input.Counts["aadhaar"])
	}
	if input.Confidence["aadhaar"] < 0.9 {
		t.Errorf("aadhaar confidence = %v, want the recorded 0.95", input.Confidence["aadhaar"])
	}
	if input.Label != "RESTRICTED" {
		t.Errorf("label = %q", input.Label)
	}
	if input.Channel != policy.USB {
		t.Errorf("channel = %q", input.Channel)
	}
	if input.Destination.Kind != "removable" {
		t.Errorf("destination = %q", input.Destination.Kind)
	}
}

// --- What the replay tells the evaluator ----------------------------------
//
// A simulation is the thing an administrator reads before enabling a rule that
// blocks people's work. It is only worth reading if it is fed the same inputs
// the fleet gets.

// The replay used to put destination_detail into both Domain and Serial,
// because the column is one untyped text field whose meaning depends on the kind
// beside it. So a rule naming a device serial matched browser uploads to a host
// of the same name, and a rule naming a domain matched USB copies to a stick
// whose serial happened to read like one.
func TestAWebUploadIsNotReplayedAsADeviceSerial(t *testing.T) {
	h := newHarness(t)
	h.record(t, 1, func(ev *protocol.Event) {
		ev.Channel = "browser_upload"
		ev.Destination = protocol.Destination{Kind: "personal", Domain: "mail.google.com"}
	})

	in := h.onlyInput(t)
	if in.Destination.Domain != "mail.google.com" {
		t.Errorf("domain = %q, want the uploaded host", in.Destination.Domain)
	}
	if in.Destination.Serial != "" {
		t.Errorf("serial = %q: a hostname was replayed as a device serial, so a rule "+
			"allow-listing one approved stick would match this upload",
			in.Destination.Serial)
	}
}

func TestAUSBCopyIsNotReplayedAsADomain(t *testing.T) {
	h := newHarness(t)
	h.record(t, 1, func(ev *protocol.Event) {
		ev.Destination = protocol.Destination{
			Kind: "removable", VID: "0781", PID: "5583", Serial: "4C530001120207115172",
		}
	})

	in := h.onlyInput(t)
	if in.Destination.Serial != "4C530001120207115172" {
		t.Errorf("serial = %q", in.Destination.Serial)
	}
	if in.Destination.Domain != "" {
		t.Errorf("domain = %q: a device serial was replayed as a hostname", in.Destination.Domain)
	}
	// And the identity the event now stores reaches the evaluator, or a
	// simulation of a vendor allow-list reports nothing where the fleet blocks.
	if in.Destination.USBVID != "0781" || in.Destination.USBPID != "5583" {
		t.Errorf("vendor/product = %q/%q, want 0781/5583",
			in.Destination.USBVID, in.Destination.USBPID)
	}
}

// The endpoint knows its operating system; a replay has to look it up, and the
// only record of it is the device row. Without this a simulation of any
// `device.os` rule reports no matches while the fleet applies it to everything.
func TestTheReplayKnowsWhichOperatingSystemTheDeviceRuns(t *testing.T) {
	h := newHarness(t)
	h.record(t, 1, nil)

	if got := h.onlyInput(t).OS; got != "windows" {
		t.Fatalf("OS = %q, want the enrolled device's windows", got)
	}
}

// onlyInput replays the single recorded event and returns its evaluator input.
func (h *harness) onlyInput(t *testing.T) policy.Input {
	t.Helper()
	events, err := h.env.DB.ReplayEvents(context.Background(), h.tenant.ID,
		h.now.Add(-store.ReplayWindow), 0)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("replayed %d events, want 1", len(events))
	}
	return events[0].Input
}

// Device-control rules replay the way a publish compiles them: the first
// rule that matches a device decides, so an allowed stick's copies are not
// counted as blocked by the broader rule behind it.
func TestBundleSimulationAppliesDeviceRuleOrder(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	h.record(t, 3, func(ev *protocol.Event) {
		ev.Destination.Serial = "ISSUED-01"
		ev.Matches, ev.Classification = nil, protocol.Classification{}
	})
	h.record(t, 2, func(ev *protocol.Event) {
		ev.Destination.Serial = "SOMEONE-ELSES"
		ev.Matches, ev.Classification = nil, protocol.Classification{}
	})

	store1 := func(name string, order int, rule policy.DeviceRule) {
		t.Helper()
		p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
			TenantID: h.tenant.ID, Name: name, Enabled: true, EvalOrder: order,
		})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := rule.Compile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
			t.Fatal(err)
		}
	}
	store1("allow issued", 10, policy.DeviceRule{
		Match: policy.DeviceMatch{Kind: policy.DeviceMatchSerial, Serial: "ISSUED-01"}, Action: policy.DeviceAllow})
	store1("block all", 20, policy.DeviceRule{
		Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceBlock})

	result, err := h.svc.RunBundle(ctx, h.tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.ByVerdict["block"] != 2 || result.ByVerdict["allow"] != 3 || result.NewlyBlocked != 2 {
		t.Errorf("by verdict %v, newly blocked %d; want 2 blocked (the unknown stick), 3 allowed",
			result.ByVerdict, result.NewlyBlocked)
	}
}
