package browser_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/policy"
)

const recordedEventID = "01938c3e-7a1b-7c00-8000-00000000abcd"

func reportableBlock() *stubDecider {
	d := explainingBlock()
	d.result.EventID = recordedEventID
	return d
}

func drainReport(t *testing.T, s *browser.Server) browser.FalsePositiveFiling {
	t.Helper()
	select {
	case f := <-s.FalsePositiveFilings():
		return f
	default:
		t.Fatal("nothing was queued for the control plane")
		return browser.FalsePositiveFiling{}
	}
}

func TestABlockOffersAReportAndTheReportCarriesItsEvent(t *testing.T) {
	s := newServer(reportableBlock())
	blocked := s.Handle(context.Background(), uploadRequest("customers.csv", "a,b\n", "https://mail.personal.example/upload"))
	if len(blocked.ReportToken) != 32 {
		t.Fatalf("ReportToken = %q, want an opaque token", blocked.ReportToken)
	}
	if blocked.ReportToken == blocked.ExceptionToken {
		t.Error("the report and the exception share a token")
	}

	resp := s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindFalsePositive,
		ReportToken: blocked.ReportToken, Comment: "  This is a test file with dummy numbers  "})
	if resp.Reason != browser.ReasonReported || !resp.Allow || resp.Message == "" {
		t.Fatalf("resp = %+v, want reported", resp)
	}
	f := drainReport(t, s)
	if f.EventID != recordedEventID {
		t.Errorf("EventID = %q, want the recorded event's id", f.EventID)
	}
	if f.PolicyID != "7f6f1d0e-1111-4222-8333-944455556666" {
		t.Errorf("PolicyID = %q", f.PolicyID)
	}
	if f.Comment != "This is a test file with dummy numbers" {
		t.Errorf("Comment = %q", f.Comment)
	}
}

func TestAReportIsSingleUseAndCannotNameItsOwnEvent(t *testing.T) {
	s := newServer(reportableBlock())
	blocked := s.Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))

	first := s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindFalsePositive,
		ReportToken: blocked.ReportToken})
	if first.Reason != browser.ReasonReported {
		t.Fatalf("first = %+v", first)
	}
	drainReport(t, s)

	again := s.Handle(context.Background(), browser.Request{ID: 3, Kind: browser.KindFalsePositive,
		ReportToken: blocked.ReportToken})
	if again.Reason != browser.ReasonReportUnavailable {
		t.Errorf("a token was used twice: %+v", again)
	}
	forged := s.Handle(context.Background(), browser.Request{ID: 4, Kind: browser.KindFalsePositive,
		ReportToken: "00000000000000000000000000000000"})
	if forged.Reason != browser.ReasonReportUnavailable {
		t.Errorf("an invented token was accepted: %+v", forged)
	}
	select {
	case f := <-s.FalsePositiveFilings():
		t.Errorf("something was queued without a valid offer: %+v", f)
	default:
	}
}

func TestAnOverLongCommentIsRefusedAndTheOfferKept(t *testing.T) {
	s := newServer(reportableBlock())
	blocked := s.Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	long := s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindFalsePositive,
		ReportToken: blocked.ReportToken, Comment: strings.Repeat("क", browser.MaxReportCommentChars+1)})
	if long.Reason != browser.ReasonMalformed {
		t.Fatalf("resp = %+v, want malformed", long)
	}
	ok := s.Handle(context.Background(), browser.Request{ID: 3, Kind: browser.KindFalsePositive,
		ReportToken: blocked.ReportToken, Comment: strings.Repeat("क", browser.MaxReportCommentChars)})
	if ok.Reason != browser.ReasonReported {
		t.Errorf("a refused comment spent the offer: %+v", ok)
	}
}

func TestNoReportIsOfferedWithoutARecordedEvent(t *testing.T) {
	// A justify prompt still waiting for its reason has recorded nothing.
	d := explainingBlock()
	d.result.Verdict, d.result.NotifyUser = policy.Justify, true
	resp := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	if resp.ReportToken != "" {
		t.Errorf("a prompt with no recorded event offered a report: %q", resp.ReportToken)
	}
	// And an allow is not explained at all.
	allow := reportableBlock()
	allow.result.Verdict, allow.result.Applied = policy.Log, false
	if r := newServer(allow).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/")); r.ReportToken != "" {
		t.Errorf("an allowed upload offered a report")
	}
}

func TestTheReportQueueIsBoundedAndNeverBlocks(t *testing.T) {
	s := newServer(reportableBlock())
	var last browser.Response
	for i := 0; i <= browser.MaxPendingReports; i++ {
		blocked := s.Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
		last = s.Handle(context.Background(), browser.Request{ID: uint64(100 + i), Kind: browser.KindFalsePositive,
			ReportToken: blocked.ReportToken})
	}
	if last.Reason != browser.ReasonReportUnavailable {
		t.Errorf("the report past a full queue = %+v, want report_unavailable", last)
	}
}

func TestCoachingNotesRideTheExplanation(t *testing.T) {
	d := reportableBlock()
	d.result.Coaching = coaching.Resolve([]string{coaching.TopicIdentity, coaching.TopicPersonal}, false, nil)
	resp := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	if len(resp.Coaching) != 2 || resp.Coaching[0].Topic != coaching.TopicIdentity {
		t.Fatalf("Coaching = %+v", resp.Coaching)
	}
	if resp.Coaching[0].HI.Body == "" || resp.Coaching[0].EN.Body == "" {
		t.Error("a note is missing a language")
	}

	d.result.Suppressed = true
	if r := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/")); len(r.Coaching) != 0 {
		t.Error("the kill switch must explain nothing, coaching included")
	}
}

func TestNoticeLinkRidesTheExplanation(t *testing.T) {
	d := reportableBlock()
	d.result.NoticeURL = "https://console.example/notice/acme"
	resp := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	if resp.NoticeURL != "https://console.example/notice/acme" {
		t.Fatalf("NoticeURL = %q", resp.NoticeURL)
	}

	d.result.Suppressed = true
	if r := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/")); r.NoticeURL != "" {
		t.Error("the kill switch must explain nothing, the notice link included")
	}
}
