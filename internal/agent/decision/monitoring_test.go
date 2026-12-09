package decision

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// PRD 38 on the endpoint: inside the workspace's monitoring exclusions the
// loop observes nothing -- it does not open the file, decide, or produce an
// event -- and outside them everything is as before.

func blockEverythingExcept(scope *policy.MonitoringScope) *policy.Bundle {
	return &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, MonitoringExclusions: scope,
		Policies: []policy.Policy{{
			ID: "all", Version: 1, Name: "block everything", Enabled: true,
			Match:  policy.Condition{Channel: []policy.Channel{policy.USB, policy.BrowserUpload}},
			Action: policy.Action{Verdict: policy.Block},
		}}}
}

func TestNothingIsObservedInsideTheMonitoringScope(t *testing.T) {
	dir := t.TempDir()
	personal := filepath.Join(dir, "Personal")
	if err := os.MkdirAll(personal, 0o700); err != nil {
		t.Fatal(err)
	}
	// Unreadable: if the loop tried to open it, the read would fail and the
	// loop would still record the metadata -- a result with an event.
	secret := filepath.Join(personal, "payslip.pdf")
	if err := os.WriteFile(secret, []byte("%PDF-1.7 salary"), 0o000); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(work, []byte("quarterly numbers"), 0o600); err != nil {
		t.Fatal(err)
	}

	scope := &policy.MonitoringScope{
		Paths:   []string{"Personal"},
		Hosts:   []string{"*.bank.example"},
		Windows: []policy.TimeWindow{{Start: "13:00", End: "14:00"}},
	}
	morning := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	lunch := time.Date(2026, 12, 9, 13, 15, 0, 0, time.Local)
	loop := New(staticBundle{blockEverythingExcept(scope)}, Options{DeviceID: "d", Enforce: true})

	usb := func(path string, at time.Time) collector.Observation {
		return collector.Observation{Channel: collector.ChannelUSB, Operation: collector.OpCreate,
			OccurredAt: at, Object: collector.Object{Path: path, Size: 15},
			Destination: collector.Destination{Kind: "removable"}}
	}
	upload := collector.Observation{Channel: collector.ChannelBrowserUpload, Operation: collector.OpUpload,
		OccurredAt: morning, Inline: []byte("statement"),
		Destination: collector.Destination{Kind: "external", Domain: "netbanking.bank.example"}}

	for name, obs := range map[string]collector.Observation{
		"a file in a personal folder": usb(secret, morning),
		"an upload to the bank":       upload,
		"a work file at lunch":        usb(work, lunch),
	} {
		got, err := loop.Evaluate(obs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.Excluded || got.Verdict != policy.Allow || got.Applied || got.Inspected {
			t.Errorf("%s: excluded %v verdict %s applied %v inspected %v; want excluded, allowed, untouched",
				name, got.Excluded, got.Verdict, got.Applied, got.Inspected)
		}
		if got.Event.EventID != "" || got.Event.Object.Path != "" || got.Event.Destination.Domain != "" {
			t.Errorf("%s: an excluded operation produced an event: %+v", name, got.Event)
		}
	}

	// Outside the scope the rule applies as ever.
	got, err := loop.Evaluate(usb(work, morning))
	if err != nil {
		t.Fatal(err)
	}
	if got.Excluded || got.Verdict != policy.Block || got.Event.EventID == "" {
		t.Errorf("a work file in work hours: excluded %v verdict %s", got.Excluded, got.Verdict)
	}
}
