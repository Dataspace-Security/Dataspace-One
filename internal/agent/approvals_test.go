package agent_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// ask sends one browser request and reads the agent's answer -- the same
// round trip upload makes, generalised to any Kind so a prompt can reuse it.
func (c *browserClient) ask(t *testing.T, req browser.Request) browser.Response {
	t.Helper()
	if err := browser.WriteMessage(c.conn, req); err != nil {
		t.Fatalf("ask the agent: %v", err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	var resp browser.Response
	if err := browser.ReadMessage(c.conn, &resp); err != nil {
		t.Fatalf("read the agent's answer: %v", err)
	}
	return resp
}

// publishApprovePolicy gives the tenant one enabled rule that requires
// remote approval for every AI prompt -- the only channel this feature
// covers.
func (h *harness) publishApprovePolicy(t *testing.T) {
	t.Helper()
	ctx := t.Context()

	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: "approve-ai-prompts",
		Enabled: true, Severity: "medium", EvalOrder: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	doc := policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.AIPrompt}},
		Action: policy.Action{Verdict: policy.Approve, Message: "Needs a manager's sign-off."},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundles.Publish(ctx, h.tenant.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// TestAnApprovedPromptSailsThroughOnRetry is the approve verdict's whole
// path end to end: the first attempt is refused and files a request, an
// operator decides it the way the console would -- directly through the
// store, since that HTTP surface is tested in internal/server/api -- and the
// device's retry of the identical prompt is let through and recorded, all
// without the kernel shim's timeout or the browser channel's own Budget ever
// being touched.
//
// The approve verdict lives on ai_prompt, the paid DLP add-on: the agent
// only watches the channel when the verified bundle makes the feature
// effective, so this test needs the entitled, group-assigned bundle that
// enableAIPrompt cuts -- the standard group-less harness's tenant-wide bundle
// can never carry it.
func TestAnApprovedPromptSailsThroughOnRetry(t *testing.T) {
	h := newHarnessInGroup(t)
	h.publishApprovePolicy(t)
	h.enableAIPrompt(t)

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	cfg.BrowserDisabled = true
	a := h.start(t, cfg)

	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool {
		return a.BundleVersion() > 0
	})

	web := dialBrowser(t, a)
	const prompt = "please summarise our Q3 customer list"
	nextReq := func(id uint64) browser.Request {
		return browser.Request{
			ID: id, Kind: browser.KindPrompt, PageURL: "https://chatgpt.com/c/abc",
			Content: base64.StdEncoding.EncodeToString([]byte(prompt)),
			Browser: "chrome", ExtensionVersion: "1.0.0",
		}
	}

	resp := web.ask(t, nextReq(1))
	if resp.Allow {
		t.Fatalf("an approve-gated prompt was allowed with nobody having decided it (reason %q)", resp.Reason)
	}
	if resp.Reason != browser.ReasonApprovalPending {
		t.Errorf("reason = %q, want approval_pending", resp.Reason)
	}

	ctx := context.Background()
	var requestID uuid.UUID
	waitFor(t, "the request to reach the control plane", 20*time.Second, func() bool {
		pending, err := h.env.DB.ListPendingApprovals(ctx, h.tenant.ID, 0)
		if err != nil || len(pending) == 0 {
			return false
		}
		requestID = pending[0].ID
		return true
	})

	admin, err := h.env.DB.CreateUser(ctx, store.User{
		TenantID: h.tenant.ID, Email: "manager@bank.example", Role: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.DecideApprovalRequest(ctx, h.tenant.ID, requestID, true, admin.ID, "cleared"); err != nil {
		t.Fatal(err)
	}

	id2 := uint64(2)
	waitFor(t, "the agent to learn the decision", 20*time.Second, func() bool {
		got := web.ask(t, nextReq(id2))
		id2++
		return got.Allow
	})

	waitFor(t, "the approved prompt event to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "ai_prompt" && e.Verdict == string(policy.Approve) {
				return e.Approved
			}
		}
		return false
	})
}
