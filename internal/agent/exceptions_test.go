package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// TestABlockedUploadExplainsItselfAndItsExceptionRequestReachesTheQueue is
// the whole of "every block explains itself and offers a request", end to
// end: the agent's answer names the policy and the data, and the request the
// person files from it reaches the control plane's Exception requests queue
// with their reason and time box -- through the agent's own background loop,
// never from inside the browser host's request.
func TestABlockedUploadExplainsItselfAndItsExceptionRequestReachesTheQueue(t *testing.T) {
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
	if resp.Allow || resp.Reason != browser.ReasonPolicyDeny {
		t.Fatalf("resp = %+v, want a policy deny", resp)
	}
	if resp.PolicyName != "block-restricted-to-usb" {
		t.Errorf("policy_name = %q", resp.PolicyName)
	}
	if len(resp.DataTypes) != 1 || resp.DataTypes[0] != "Aadhaar number" {
		t.Errorf("data_types = %v, want [Aadhaar number]", resp.DataTypes)
	}
	if resp.ExceptionToken == "" {
		t.Fatal("the block offered no exception request")
	}

	web.next++
	asked := web.ask(t, browser.Request{
		ID: web.next, Kind: browser.KindException, ExceptionToken: resp.ExceptionToken,
		Reason: "Sending the reconciliation to the auditor", Duration: "1w",
	})
	if asked.Reason != browser.ReasonExceptionRequested {
		t.Fatalf("exception request answered %+v", asked)
	}

	var got store.ApprovalRequest
	waitFor(t, "the exception request to reach the queue", 20*time.Second, func() bool {
		pending, err := h.env.DB.ListPendingApprovals(context.Background(), h.tenant.ID, 0)
		if err != nil || len(pending) == 0 {
			return false
		}
		got = pending[0]
		return true
	})
	if got.Kind != store.ApprovalKindException || got.Duration != "1w" ||
		got.Reason != "Sending the reconciliation to the auditor" ||
		got.PolicyName != "block-restricted-to-usb" || got.Channel != "browser_upload" {
		t.Errorf("queued = %+v", got)
	}
}
