package browser_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

// TestMissedChecksAreCountedNotEvaluated: DLP-4. The extension's report of
// checks it allowed while the agent was away is counted, capped, answered
// with an acknowledgement, and never sent to the decider -- it has no
// content to decide on.
func TestMissedChecksAreCountedNotEvaluated(t *testing.T) {
	d := blockingDecider()
	s := newServer(d)

	missed := make([]browser.MissedCheck, browser.MaxMissedPerReport+10)
	for i := range missed {
		missed[i] = browser.MissedCheck{Kind: browser.KindUpload, Host: "drive.example.com", At: int64(i)}
	}
	resp := s.Handle(context.Background(), browser.Request{ID: 7, Kind: browser.KindMissed, Missed: missed})
	if !resp.Allow || resp.Reason != browser.ReasonAcknowledge || resp.ID != 7 {
		t.Fatalf("response = %+v, want an acknowledged allow for id 7", resp)
	}
	if got := s.Stats().Missed; got != browser.MaxMissedPerReport {
		t.Fatalf("missed = %d, want the per-report cap %d", got, browser.MaxMissedPerReport)
	}
	if d.count() != 0 {
		t.Fatal("a missed-check report was evaluated as if it were an upload")
	}
}
