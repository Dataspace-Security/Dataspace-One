package decision_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
)

// expiringAllowBundle: a visitor's stick allowed until expires, every other
// removable device blocked -- compiled the way the server compiles it.
func expiringAllowBundle(t *testing.T, expires time.Time) *policy.Bundle {
	t.Helper()
	rules := map[string]policy.DeviceRule{
		"allow-visitor": {
			Match:  policy.DeviceMatch{Kind: policy.DeviceMatchSerial, Serial: "VISITOR-01"},
			Action: policy.DeviceAllow, ExpiresAt: &expires,
		},
		"block-usb": {Match: policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}, Action: policy.DeviceBlock},
	}
	order := map[string]int{"allow-visitor": 10, "block-usb": 1000}
	var ps []policy.Policy
	for id, r := range rules {
		doc, err := r.Compile(id)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, policy.Policy{ID: id, Version: 1, Name: id, Enabled: true, Order: order[id],
			Match: doc.Match, Action: doc.Action})
	}
	policy.ApplyDeviceControlOrder(ps, rules)
	return &policy.Bundle{Version: 1, Policies: ps, DefaultVerdict: policy.Log, FailOpen: true}
}

// The device's clock says the allow has a day to run, but the control plane
// has said it is later than the allow's end: the allow no longer applies,
// including for a file whose allow was cached before the server time came in.
func TestAServerTimePastTheExpiryEndsTheAllowOnASetBackClock(t *testing.T) {
	expires := time.Date(2026, 11, 26, 18, 0, 0, 0, time.UTC)
	clk := &clock{t: expires.Add(-24 * time.Hour)}
	loop := decision.New(fixedBundle{expiringAllowBundle(t, expires)}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "visitor@bank.example", Now: clk.now,
	})
	path, size := writeFile(t, "slides.txt", "quarterly slides")
	obs := usbCopy(path, size)
	obs.Destination.Serial = "VISITOR-01"

	got, err := loop.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Allow {
		t.Fatalf("before expiry by every clock: %q, want allow", got.Verdict)
	}

	// An older server time changes nothing.
	loop.ObserveServerTime(expires.Add(-48 * time.Hour))
	if got, _ = loop.Evaluate(obs); got.Verdict != policy.Allow {
		t.Fatalf("an earlier server time: %q, want allow", got.Verdict)
	}

	// The heartbeat says it is an hour past the end; the device's clock
	// still says a day before it.
	loop.ObserveServerTime(expires.Add(time.Hour))
	if got, _ = loop.Evaluate(obs); got.Verdict != policy.Block {
		t.Fatalf("server time past expiry, device clock before it: %q, want block", got.Verdict)
	}
	// And it does not go back once seen.
	loop.ObserveServerTime(expires.Add(-time.Hour))
	if got, _ = loop.Evaluate(obs); got.Verdict != policy.Block {
		t.Fatalf("after an earlier server time: %q, want block", got.Verdict)
	}
}

// The signed bundle's own compile time counts the same way, so a device that
// restarts with its clock set back, before its first heartbeat, still does
// not judge rules earlier than the bundle it holds was made.
func TestABundleCompiledAfterTheExpiryEndsTheAllowOnASetBackClock(t *testing.T) {
	expires := time.Date(2026, 11, 26, 18, 0, 0, 0, time.UTC)
	b := expiringAllowBundle(t, expires)
	b.CompiledAt = expires.Add(time.Minute)
	loop := decision.New(fixedBundle{b}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "visitor@bank.example",
		Now: func() time.Time { return expires.Add(-24 * time.Hour) },
	})
	path, size := writeFile(t, "slides.txt", "quarterly slides")
	obs := usbCopy(path, size)
	obs.Destination.Serial = "VISITOR-01"
	if got, _ := loop.Evaluate(obs); got.Verdict != policy.Block {
		t.Fatalf("bundle compiled after expiry, device clock before it: %q, want block", got.Verdict)
	}
}

// On a correct clock, the allow ends at its moment by the device's own
// clock with no heartbeat at all, even for a file whose allow is cached.
func TestAnExpiringAllowIsNotServedFromTheCacheAfterItEnds(t *testing.T) {
	expires := time.Date(2026, 11, 26, 18, 0, 0, 0, time.UTC)
	clk := &clock{t: expires.Add(-time.Minute)}
	loop := decision.New(fixedBundle{expiringAllowBundle(t, expires)}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1", DefaultUser: "visitor@bank.example", Now: clk.now,
	})
	path, size := writeFile(t, "slides.txt", "quarterly slides")
	obs := usbCopy(path, size)
	obs.Destination.Serial = "VISITOR-01"
	if got, _ := loop.Evaluate(obs); got.Verdict != policy.Allow {
		t.Fatalf("a minute before expiry: %q, want allow", got.Verdict)
	}
	clk.set(expires)
	if got, _ := loop.Evaluate(obs); got.Verdict != policy.Block {
		t.Fatalf("at expiry, same file: %q, want block (a cached allow was served)", got.Verdict)
	}
}
