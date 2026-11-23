package decision_test

import (
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
)

// justifyRestrictedToUSB is the canonical rule a stricter-on-repeat override
// tightens: restricted data to USB asks for a reason.
func justifyRestrictedToUSB() *policy.Bundle {
	b := blockRestrictedToUSB()
	b.Policies[0].Action = policy.Action{Verdict: policy.Justify, Message: "Why?"}
	return b
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// The endpoint enforces an override from the bundle it holds, with no server
// in the loop, and lets it lapse on its own clock -- including for a file
// whose verdict it has already cached under the override.
func TestOverrideIsEnforcedOfflineUntilItExpires(t *testing.T) {
	start := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	clk := &clock{t: start}

	b := justifyRestrictedToUSB()
	b.Overrides = []policy.Override{{
		ID: "esc-1", Kind: policy.OverrideRepeat, PolicyID: "pol-usb", Verdict: policy.Block,
		Users: []string{"samiran@bank.example"}, Expires: start.Add(24 * time.Hour),
	}}
	loop := decision.New(fixedBundle{b}, decision.Options{
		AgentVersion: "test", DeviceID: "dev-1",
		DefaultUser: "samiran@bank.example", Now: clk.now,
	})
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))

	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block {
		t.Fatalf("under the override: %q, want block", got.Verdict)
	}

	// Same file, same bundle, one second before expiry: still blocked.
	clk.set(start.Add(24*time.Hour - time.Second))
	if got, _ = loop.Evaluate(usbCopy(path, size)); got.Verdict != policy.Block {
		t.Fatalf("just before expiry: %q, want block", got.Verdict)
	}

	// The bundle has not changed, the verdict was cached under the override,
	// and the override has now lapsed: the policy's own verdict is back.
	clk.set(start.Add(24 * time.Hour))
	if got, _ = loop.Evaluate(usbCopy(path, size)); got.Verdict != policy.Justify {
		t.Fatalf("after expiry: %q, want the policy's own justify (a stale cached block was served)", got.Verdict)
	}
}

// Another user on the same device is not touched by a per-user override.
func TestRepeatOverrideIsPerUser(t *testing.T) {
	start := time.Now().UTC()
	b := justifyRestrictedToUSB()
	b.Overrides = []policy.Override{{
		ID: "esc-1", PolicyID: "pol-usb", Verdict: policy.Block,
		Users: []string{"someone-else@bank.example"}, Expires: start.Add(time.Hour),
	}}
	loop := newLoop(b)
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))
	got, err := loop.Evaluate(usbCopy(path, size))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Justify {
		t.Errorf("verdict = %q, want justify for a user the override does not name", got.Verdict)
	}
}
