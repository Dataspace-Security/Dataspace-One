package decision_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
)

func failClosedBundle() *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "fc", Version: 1, Enabled: true,
			Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
			Action: policy.Action{Verdict: policy.Block, FailClosed: true},
		}},
	}
}

func failClosedLoop(enforce bool, b *policy.Bundle) *decision.Loop {
	return decision.New(fixedBundle{b}, decision.Options{
		Enforce: enforce, AgentVersion: "test", DeviceID: "dev-1",
	})
}

// TestFailClosedForHonoursEnforcementState: a budget-expiry deny is only ever
// allowed while enforcement is actually applied.
func TestFailClosedForHonoursEnforcementState(t *testing.T) {
	usb := collector.Observation{Channel: collector.ChannelUSB}

	t.Run("monitor mode is false", func(t *testing.T) {
		if failClosedLoop(false, failClosedBundle()).FailClosedFor(usb) {
			t.Error("monitor mode must never fail closed")
		}
	})

	t.Run("suppressed is false", func(t *testing.T) {
		l := failClosedLoop(true, failClosedBundle())
		l.SetSuppressed(true)
		if l.FailClosedFor(usb) {
			t.Error("the kill switch must stop fail-closed too")
		}
	})

	t.Run("enforce with a matching policy is true", func(t *testing.T) {
		l := failClosedLoop(true, failClosedBundle())
		if !l.FailClosedFor(usb) {
			t.Error("enforce mode with an applicable fail-closed policy should fail closed")
		}
		l.SetSuppressed(true)
		l.SetSuppressed(false)
		if !l.FailClosedFor(usb) {
			t.Error("re-enabling enforcement should restore fail-closed")
		}
	})

	t.Run("other channel is false", func(t *testing.T) {
		l := failClosedLoop(true, failClosedBundle())
		if l.FailClosedFor(collector.Observation{Channel: collector.ChannelNetworkShare}) {
			t.Error("a usb-only policy must not fail closed network_share")
		}
	})

	t.Run("no bundle is false", func(t *testing.T) {
		if failClosedLoop(true, nil).FailClosedFor(usb) {
			t.Error("a device with no policy must not deny")
		}
	})
}
