package browser_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/agent/browser"
	"github.com/dataspace-security/dlp/internal/policy"
)

func approveDecider() *stubDecider {
	return &stubDecider{result: browser.Result{
		Verdict: policy.Approve, Applied: true,
	}}
}

func promptReq(id uint64, text string) browser.Request {
	return browser.Request{ID: id, Kind: browser.KindPrompt, PageURL: "https://chat.assistant.example/",
		Content: base64Of(text)}
}

func base64Of(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// TestApproveRefusesUntilFiled is approve's version of
// TestJustifyRefusesUntilAnswered: the first ask refuses, records nothing --
// the outcome is not known yet -- and files exactly one request for a human
// to decide.
func TestApproveRefusesUntilFiled(t *testing.T) {
	d := approveDecider()
	s := newServer(d)

	resp := s.Handle(context.Background(), promptReq(1, "please summarise our Q3 customer list"))

	if resp.Allow {
		t.Fatal("an approve verdict let the prompt through with nobody having decided it")
	}
	if resp.Reason != browser.ReasonApprovalPending {
		t.Errorf("reason = %q, want approval_pending", resp.Reason)
	}
	if resp.Message == "" {
		t.Error("the user was refused with no explanation")
	}
	if n := len(d.recordedObs()); n != 0 {
		t.Fatalf("%d events recorded before anyone decided; the outcome had not happened yet", n)
	}

	select {
	case filing := <-s.ApprovalFilings():
		if filing.Channel != "ai_prompt" {
			t.Errorf("filing channel = %q, want ai_prompt", filing.Channel)
		}
		if filing.DedupeKey == "" {
			t.Error("filing carries no dedupe key")
		}
	default:
		t.Fatal("the first ask did not file a request")
	}
}

// TestApproveDoesNotRefileWhilePending: a device retrying the same content
// every few seconds while nobody has decided yet must not flood the
// approver's queue with one filing per retry.
func TestApproveDoesNotRefileWhilePending(t *testing.T) {
	d := approveDecider()
	s := newServer(d)

	req := promptReq(1, "the same prompt")
	s.Handle(context.Background(), req)
	<-s.ApprovalFilings() // drain the one filing the first ask produced

	req.ID = 2
	s.Handle(context.Background(), req)

	select {
	case filing := <-s.ApprovalFilings():
		t.Fatalf("a retry while still pending filed a second request: %+v", filing)
	default:
	}
}

// TestApprovedRetrySucceedsAndIsRecordedOnce: once the background loop has
// learned a decision, the very next attempt of the same content sails
// through and is recorded exactly once, carrying Approved.
func TestApprovedRetrySucceedsAndIsRecordedOnce(t *testing.T) {
	d := approveDecider()
	s := newServer(d)

	req := promptReq(1, "please summarise our Q3 customer list")
	s.Handle(context.Background(), req)
	filing := <-s.ApprovalFilings()

	s.NoteApprovalFiled(filing.DedupeKey, "req-1", "pending")
	s.NoteApprovalDecision(filing.DedupeKey, "req-1", "approved")

	req.ID = 2
	resp := s.Handle(context.Background(), req)

	if !resp.Allow {
		t.Fatalf("an approved retry was still refused (%s)", resp.Reason)
	}
	if resp.Reason != browser.ReasonApproved {
		t.Errorf("reason = %q, want approved", resp.Reason)
	}

	recorded := d.recordedObs()
	if len(recorded) != 1 {
		t.Fatalf("%d events recorded, want exactly 1", len(recorded))
	}
	if !recorded[0].Approved {
		t.Error("the recorded event does not carry Approved")
	}
	if recorded[0].ApprovalDenied {
		t.Error("an approved operation recorded ApprovalDenied")
	}
}

// TestDeniedRetryIsRefusedAndRecorded is approve's version of
// TestDecliningIsRefusedAndStillRecorded: a denial is an outcome, and it is
// recorded as one.
func TestDeniedRetryIsRefusedAndRecorded(t *testing.T) {
	d := approveDecider()
	s := newServer(d)

	req := promptReq(1, "please summarise our Q3 customer list")
	s.Handle(context.Background(), req)
	filing := <-s.ApprovalFilings()
	s.NoteApprovalFiled(filing.DedupeKey, "req-1", "pending")
	s.NoteApprovalDecision(filing.DedupeKey, "req-1", "denied")

	req.ID = 2
	resp := s.Handle(context.Background(), req)

	if resp.Allow {
		t.Fatal("a denied operation was permitted")
	}
	if resp.Reason != browser.ReasonApprovalDenied {
		t.Errorf("reason = %q, want approval_denied", resp.Reason)
	}

	recorded := d.recordedObs()
	if len(recorded) != 1 || !recorded[0].ApprovalDenied {
		t.Fatalf("a denied decision recorded %+v; that it was reviewed and refused is the finding", recorded)
	}
}

// TestApproveDifferentContentFilesItsOwnRequest: a decision on one prompt
// must never answer for a different one -- the dedupe key has to be a
// function of the content, not just "there is an approve policy".
func TestApproveDifferentContentFilesItsOwnRequest(t *testing.T) {
	d := approveDecider()
	s := newServer(d)

	first := promptReq(1, "prompt A")
	s.Handle(context.Background(), first)
	filingA := <-s.ApprovalFilings()
	s.NoteApprovalFiled(filingA.DedupeKey, "req-a", "pending")
	s.NoteApprovalDecision(filingA.DedupeKey, "req-a", "approved")

	second := promptReq(2, "prompt B, a completely different request")
	resp := s.Handle(context.Background(), second)

	if resp.Allow {
		t.Fatal("a decision on one prompt was applied to a different one")
	}
	if resp.Reason != browser.ReasonApprovalPending {
		t.Errorf("reason = %q, want approval_pending for the unrelated content", resp.Reason)
	}
	select {
	case filingB := <-s.ApprovalFilings():
		if filingB.DedupeKey == filingA.DedupeKey {
			t.Error("two different prompts produced the same dedupe key")
		}
	default:
		t.Fatal("the unrelated content did not file its own request")
	}
}

// TestApprovalCacheExpiresAndRefiles: an approval from a while ago is not
// standing permission forever -- once ApprovalCacheTTL has passed, the same
// content is asked about again rather than auto-allowed from a stale cache.
func TestApprovalCacheExpiresAndRefiles(t *testing.T) {
	now := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	d := approveDecider()
	s := browser.New(browser.Options{
		Decider: d, Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return now },
	})

	req := promptReq(1, "please summarise our Q3 customer list")
	s.Handle(context.Background(), req)
	filing := <-s.ApprovalFilings()
	s.NoteApprovalFiled(filing.DedupeKey, "req-1", "pending")
	s.NoteApprovalDecision(filing.DedupeKey, "req-1", "approved")

	now = now.Add(browser.ApprovalCacheTTL + time.Minute)

	req.ID = 2
	resp := s.Handle(context.Background(), req)
	if resp.Allow {
		t.Fatal("a decision older than ApprovalCacheTTL was still honoured")
	}
	if resp.Reason != browser.ReasonApprovalPending {
		t.Errorf("reason = %q, want approval_pending -- the stale decision should have expired", resp.Reason)
	}
	select {
	case <-s.ApprovalFilings():
	default:
		t.Fatal("an expired decision did not file a fresh request")
	}
}

// TestApprovalFilingQueueIsBounded: a page that fires many approve-gated
// operations must not be able to pin unbounded queued work, the same
// admission-control property MaxPendingPrompts gives justify.
func TestApprovalFilingQueueIsBounded(t *testing.T) {
	d := approveDecider()
	s := newServer(d)

	for i := range browser.MaxPendingApprovalFilings + 8 {
		req := promptReq(uint64(i+1), fmt.Sprintf("distinct prompt content %d", i))
		s.Handle(context.Background(), req)
	}

	n := 0
drain:
	for {
		select {
		case <-s.ApprovalFilings():
			n++
		default:
			break drain
		}
	}
	if n != browser.MaxPendingApprovalFilings {
		t.Fatalf("%d filings queued, want exactly %d", n, browser.MaxPendingApprovalFilings)
	}
}
