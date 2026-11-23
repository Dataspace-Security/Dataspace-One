package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// TestAReportedFalsePositiveReachesTheControlPlaneWithItsEvent is "Report
// as false positive" end to end: the block offers it with a coaching note,
// the report filed from it is sent by the agent's own background loop, and
// on the control plane it is linked to the very event the block recorded.
func TestAReportedFalsePositiveReachesTheControlPlaneWithItsEvent(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	cfg.BrowserDisabled = true
	a := h.start(t, cfg)
	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	web := dialBrowser(t, a)
	resp := web.upload(t, "customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n",
		"https://mail.personal.example/send")
	if resp.Allow || resp.ReportToken == "" {
		t.Fatalf("resp = %+v, want a block offering a report", resp)
	}
	if len(resp.Coaching) == 0 || resp.Coaching[0].Topic != "aadhaar-pan" || resp.Coaching[0].HI.Body == "" {
		t.Errorf("coaching = %+v, want the Aadhaar note in both languages", resp.Coaching)
	}

	web.next++
	reported := web.ask(t, browser.Request{
		ID: web.next, Kind: browser.KindFalsePositive, ReportToken: resp.ReportToken,
		Comment: "Synthetic numbers from the onboarding deck",
	})
	if reported.Reason != browser.ReasonReported {
		t.Fatalf("report answered %+v", reported)
	}

	ctx := context.Background()
	var event store.Event
	waitFor(t, "the blocked upload's event to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "browser_upload" {
				event = e
				return true
			}
		}
		return false
	})
	key := store.EventKey{DeviceID: event.DeviceID, EventID: event.EventID}
	waitFor(t, "the report to reach the control plane, linked to that event", 20*time.Second, func() bool {
		reports, err := h.env.DB.EmployeeReportsFor(ctx, h.tenant.ID, []store.EventKey{key})
		if err != nil {
			return false
		}
		r, ok := reports[key]
		return ok && r.Comment == "Synthetic numbers from the onboarding deck"
	})
}
