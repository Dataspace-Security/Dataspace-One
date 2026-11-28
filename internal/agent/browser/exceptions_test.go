package browser_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/policy"
)

func explainingBlock() *stubDecider {
	return &stubDecider{result: browser.Result{
		Verdict: policy.Block, Applied: true,
		PolicyID: "7f6f1d0e-1111-4222-8333-944455556666", PolicyName: "No customer data to personal webmail",
		DataTypes: []string{"Aadhaar number"}, Instead: "Use the approved file share",
		ApprovedAITool: "https://ai.bank.example/chat",
	}}
}

func TestABlockExplainsItselfAndOffersAnException(t *testing.T) {
	s := newServer(explainingBlock())
	resp := s.Handle(context.Background(), uploadRequest("customers.csv", "a,b\n", "https://mail.personal.example/upload"))

	if resp.Allow || resp.Reason != browser.ReasonPolicyDeny {
		t.Fatalf("resp = %+v, want a policy deny", resp)
	}
	if resp.PolicyName != "No customer data to personal webmail" {
		t.Errorf("PolicyName = %q", resp.PolicyName)
	}
	if len(resp.DataTypes) != 1 || resp.DataTypes[0] != "Aadhaar number" {
		t.Errorf("DataTypes = %v", resp.DataTypes)
	}
	if resp.Instead != "Use the approved file share" {
		t.Errorf("Instead = %q", resp.Instead)
	}
	if resp.ApprovedToolURL != "" {
		t.Errorf("an upload was offered an AI tool: %q", resp.ApprovedToolURL)
	}
	if len(resp.ExceptionToken) != 32 {
		t.Errorf("ExceptionToken = %q, want an opaque token", resp.ExceptionToken)
	}
}

func TestAnAIPromptOffersTheApprovedTool(t *testing.T) {
	s := newServer(explainingBlock())
	resp := s.Handle(context.Background(), promptReq(4, "summarise this customer for me please"))
	if resp.ApprovedToolURL != "https://ai.bank.example/chat" || resp.ApprovedToolName != "ai.bank.example" {
		t.Errorf("approved tool = %q / %q", resp.ApprovedToolURL, resp.ApprovedToolName)
	}
}

func TestAnUnsafeToolLinkIsNotOffered(t *testing.T) {
	d := explainingBlock()
	d.result.ApprovedAITool = "javascript:alert(1)"
	resp := newServer(d).Handle(context.Background(), promptReq(4, "summarise this customer for me please"))
	if resp.ApprovedToolURL != "" || resp.ApprovedToolName != "" {
		t.Errorf("a javascript: link was offered: %q", resp.ApprovedToolURL)
	}
}

func TestAnAllowIsNotExplained(t *testing.T) {
	d := explainingBlock()
	d.result.Verdict, d.result.Applied = policy.Log, false
	resp := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	if resp.PolicyName != "" || resp.ExceptionToken != "" {
		t.Errorf("an allowed upload was explained: %+v", resp)
	}
}

func TestTheKillSwitchExplainsNothing(t *testing.T) {
	d := explainingBlock()
	d.result.Suppressed = true
	resp := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	if resp.PolicyName != "" || resp.ExceptionToken != "" {
		t.Errorf("a suppressed decision was explained: %+v", resp)
	}
}

func TestAWarnAndAJustifyOfferAnExceptionToo(t *testing.T) {
	for _, v := range []policy.Verdict{policy.Warn, policy.Justify} {
		d := explainingBlock()
		d.result.Verdict, d.result.NotifyUser = v, true
		resp := newServer(d).Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
		if resp.ExceptionToken == "" || resp.PolicyName == "" {
			t.Errorf("%s: not explained: %+v", v, resp)
		}
	}
}

func TestAnAIResponseIsNeverOfferedAnException(t *testing.T) {
	s := newServer(explainingBlock())
	resp := s.Handle(context.Background(), browser.Request{ID: 9, Kind: browser.KindResponse,
		PageURL: "https://chat.assistant.example/", Content: base64Of("a reply that already rendered")})
	if resp.ExceptionToken != "" {
		t.Error("a response already on screen was offered an exception")
	}
}

func TestAskingForAnExceptionFilesItWithReasonAndDuration(t *testing.T) {
	d := explainingBlock()
	s := newServer(d)
	blocked := s.Handle(context.Background(), uploadRequest("customers.csv", "a,b\n", "https://mail.personal.example/upload"))

	resp := s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindException,
		ExceptionToken: blocked.ExceptionToken, Reason: "  Sending the monthly reconciliation to the auditor  ",
		Duration: "1d"})
	if resp.Reason != browser.ReasonExceptionRequested {
		t.Fatalf("resp = %+v, want exception_requested", resp)
	}
	if resp.Message == "" {
		t.Error("the person was not told what happens next")
	}

	select {
	case f := <-s.ApprovalFilings():
		if f.Kind != "exception" || f.Duration != "1d" || f.PolicyID != "7f6f1d0e-1111-4222-8333-944455556666" {
			t.Errorf("filing = %+v", f)
		}
		if f.Reason != "Sending the monthly reconciliation to the auditor" {
			t.Errorf("reason = %q, want it trimmed", f.Reason)
		}
		if f.Channel != "browser_upload" || !strings.HasPrefix(f.DedupeKey, "exception:") {
			t.Errorf("channel/dedupe = %q / %q", f.Channel, f.DedupeKey)
		}
		if f.Destination != "mail.personal.example" {
			t.Errorf("destination = %q, want the host the upload was going to", f.Destination)
		}
		// L-4: the operation too, so an approve-once is not spent by a paste.
		if f.Operation != "upload" {
			t.Errorf("operation = %q, want upload", f.Operation)
		}
		if !strings.Contains(f.Message, "customers.csv to mail.personal.example") ||
			!strings.Contains(f.Message, "No customer data to personal webmail") {
			t.Errorf("message = %q, want what and which policy", f.Message)
		}
	default:
		t.Fatal("no filing was queued")
	}

	// Nothing about an exception request is an operation: nothing recorded,
	// nothing evaluated a second time.
	if n := d.count(); n != 1 {
		t.Errorf("the decider ran %d times, want once (for the upload only)", n)
	}
}

func TestAnExceptionOfferIsSingleUse(t *testing.T) {
	s := newServer(explainingBlock())
	blocked := s.Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	ask := browser.Request{ID: 2, Kind: browser.KindException, ExceptionToken: blocked.ExceptionToken,
		Reason: "quarterly filing for the regulator", Duration: "1w"}
	if r := s.Handle(context.Background(), ask); r.Reason != browser.ReasonExceptionRequested {
		t.Fatalf("first ask = %+v", r)
	}
	if r := s.Handle(context.Background(), ask); r.Reason != browser.ReasonExceptionUnavailable {
		t.Errorf("second ask with the same token = %+v, want exception_unavailable", r)
	}
}

func TestAnExceptionRequestNeedsAKnownTokenAReasonAndATimeBox(t *testing.T) {
	s := newServer(explainingBlock())
	blocked := s.Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
	cases := map[string]browser.Request{
		"made-up token": {Kind: browser.KindException, ExceptionToken: "00000000000000000000000000000000",
			Reason: "a perfectly good reason", Duration: "1h"},
		"no reason":   {Kind: browser.KindException, ExceptionToken: blocked.ExceptionToken, Reason: "  ", Duration: "1h"},
		"too short":   {Kind: browser.KindException, ExceptionToken: blocked.ExceptionToken, Reason: "pls", Duration: "1h"},
		"bad box":     {Kind: browser.KindException, ExceptionToken: blocked.ExceptionToken, Reason: "a perfectly good reason", Duration: "1y"},
		"no time box": {Kind: browser.KindException, ExceptionToken: blocked.ExceptionToken, Reason: "a perfectly good reason"},
	}
	for name, req := range cases {
		if r := s.Handle(context.Background(), req); r.Reason == browser.ReasonExceptionRequested {
			t.Errorf("%s: filed anyway", name)
		}
	}
	select {
	case f := <-s.ApprovalFilings():
		t.Errorf("a filing was queued: %+v", f)
	default:
	}
}

func TestAskingTwiceAboutTheSameThingFilesOnce(t *testing.T) {
	s := newServer(explainingBlock())
	for i := 0; i < 2; i++ {
		blocked := s.Handle(context.Background(), uploadRequest("a.csv", "a,b\n", "https://x.example/"))
		r := s.Handle(context.Background(), browser.Request{Kind: browser.KindException,
			ExceptionToken: blocked.ExceptionToken, Reason: "a perfectly good reason", Duration: "1h"})
		if r.Reason != browser.ReasonExceptionRequested {
			t.Fatalf("ask %d = %+v", i, r)
		}
	}
	<-s.ApprovalFilings()
	select {
	case f := <-s.ApprovalFilings():
		t.Errorf("the same exception was filed twice: %+v", f)
	default:
	}
}

func TestOnlyTheAccountDomainReachesTheObservation(t *testing.T) {
	d := blockingDecider()
	s := newServer(d)
	req := uploadRequest("a.csv", "a,b\n", "https://drive.google.com/upload")
	for raw, want := range map[string]string{
		"Bank.Example":         "bank.example",
		"samiran@bank.example": "", // a whole address is not a domain, and is dropped
		"not a domain":         "",
		"":                     "",
	} {
		req.AccountDomain = raw
		s.Handle(context.Background(), req)
		obs, _ := d.last()
		if obs.Destination.AccountDomain != want {
			t.Errorf("account_domain %q reached the observation as %q, want %q", raw, obs.Destination.AccountDomain, want)
		}
	}
	req.AccountDomain, req.AccountConsumer = "", true
	s.Handle(context.Background(), req)
	if obs, _ := d.last(); !obs.Destination.AccountConsumer {
		t.Error("account_consumer did not reach the observation")
	}
}
