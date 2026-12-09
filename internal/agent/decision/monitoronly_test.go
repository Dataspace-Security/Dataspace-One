package decision_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
)

// A sampled read (Windows or macOS messaging app) is decided like any other,
// but a Block on it is never recorded as enforced: nothing stopped it.
func TestAMonitorOnlyObservationIsNeverEnforced(t *testing.T) {
	b := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, FailOpen: true, Policies: []policy.Policy{{
		ID: "chat", Version: 1, Enabled: true, Order: 1,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.Messaging}},
			{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
		}},
		Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
	}}}
	loop := decision.New(fixedBundle{b}, decision.Options{Enforce: true, DeviceID: "d", Now: time.Now})
	path, size := writeFile(t, "customers.csv", "aadhaar: "+synthAadhaar(t))
	obs := collector.Observation{
		Channel: collector.ChannelMessaging, Operation: collector.OpUpload, OccurredAt: time.Now(),
		Object: collector.Object{Path: path, Size: size}, Destination: collector.Destination{Kind: "external", Domain: "whatsapp"},
	}
	got, err := loop.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block || !got.Applied {
		t.Fatalf("the enforcing path: %s applied=%v", got.Verdict, got.Applied)
	}
	obs.MonitorOnly = true
	got, err = loop.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block || got.Applied || got.Event.Verdict.Enforced {
		t.Fatalf("monitor-only: %s applied=%v enforced=%v", got.Verdict, got.Applied, got.Event.Verdict.Enforced)
	}
}
