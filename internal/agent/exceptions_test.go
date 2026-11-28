package agent_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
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

// startForExceptions runs an enforcing agent that asks after its exceptions
// every few hundred milliseconds rather than every two minutes.
func (h *harness) startForExceptions(t *testing.T) *agent.Agent {
	t.Helper()
	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	cfg.BrowserDisabled = true
	a := h.startWith(t, cfg, func(o *agent.Options) { o.ExceptionInterval = 200 * time.Millisecond })
	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool { return a.BundleVersion() > 0 })
	return a
}

// TestAnApprovedExceptionLetsThePersonThroughUntilItExpires is the whole of
// "an employee gets an approved exception without a ticket", online: blocked,
// asks from the prompt, an approver grants a shorter time box than asked, the
// device lets the same upload through to the same destination (and nowhere
// else), and once the exception's time is up -- on the device's own clock,
// with the network gone -- it blocks again.
func TestAnApprovedExceptionLetsThePersonThroughUntilItExpires(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	a := h.startForExceptions(t)
	web := dialBrowser(t, a)

	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	const target = "https://mail.personal.example/send"
	blocked := web.upload(t, "customers.csv", body, target)
	if blocked.Allow || blocked.ExceptionToken == "" {
		t.Fatalf("first upload = %+v, want a block offering an exception", blocked)
	}
	web.next++
	if asked := web.ask(t, browser.Request{
		ID: web.next, Kind: browser.KindException, ExceptionToken: blocked.ExceptionToken,
		Reason: "Sending the reconciliation to the auditor", Duration: "1d",
	}); asked.Reason != browser.ReasonExceptionRequested {
		t.Fatalf("exception request answered %+v", asked)
	}

	var req store.ApprovalRequest
	waitFor(t, "the request to reach the queue", 20*time.Second, func() bool {
		pending, err := h.env.DB.ListPendingApprovals(context.Background(), h.tenant.ID, 0)
		if err != nil || len(pending) == 0 {
			return false
		}
		req = pending[0]
		return true
	})
	if req.Destination != "mail.personal.example" {
		t.Errorf("request destination = %q", req.Destination)
	}

	approver, err := h.env.DB.CreateUser(t.Context(), store.User{TenantID: h.tenant.ID, Email: "approver@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := h.env.DB.ApproveException(t.Context(), h.tenant.ID, store.ApproveExceptionInput{
		ApprovalID: req.ID, DecidedBy: approver.ID, Duration: "1h", Narrow: true,
	}, time.Now().UTC())
	if err != nil || grant == nil {
		t.Fatalf("approve: %v", err)
	}

	waitFor(t, "the approved exception to let the upload through", 20*time.Second, func() bool {
		return web.upload(t, "customers.csv", body, target).Allow
	})
	// Narrowed to the destination asked about: elsewhere is still stopped.
	if other := web.upload(t, "customers.csv", body, "https://files.elsewhere.example/up"); other.Allow {
		t.Errorf("the exception reached another destination: %+v", other)
	}

	// The person is told, once, on their next page.
	web.next++
	notices := web.ask(t, browser.Request{ID: web.next, Kind: browser.KindNotices})
	if len(notices.Notices) != 1 || notices.Notices[0].Status != "approved" ||
		!strings.Contains(notices.Notices[0].Message, "block-restricted-to-usb") ||
		!strings.Contains(notices.Notices[0].Message, "approved until") {
		t.Errorf("notices = %+v", notices.Notices)
	}
	web.next++
	if again := web.ask(t, browser.Request{ID: web.next, Kind: browser.KindNotices}); len(again.Notices) != 0 {
		t.Errorf("told twice: %+v", again.Notices)
	}

	// Bring the expiry close, let the device fetch that, then take the
	// network away: what ends the exception is the device's own clock.
	held := a.ExceptionSeq()
	conn := h.env.AdminConn(t)
	if _, err := conn.Exec(t.Context(), `update exception_grants set expires_at = now() + interval '3 seconds' where id = $1`, grant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(t.Context(), `update device_exception_state set seq = seq + 1 where tenant_id = $1`, h.tenant.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the shortened exception to reach the device", 20*time.Second, func() bool {
		return a.ExceptionSeq() > held
	})
	h.outage.begin()
	t.Cleanup(h.outage.end)

	waitFor(t, "the expired exception to stop letting the upload through", 20*time.Second, func() bool {
		return !web.upload(t, "customers.csv", body, target).Allow
	})
}

// TestAnOfflineCodeGrantsAnExceptionWithNoNetwork: the device has its code
// key from its last check-in; the network goes; an administrator issues a
// code; the person types it into the block panel and the upload goes through.
// The same code typed again is refused.
func TestAnOfflineCodeGrantsAnExceptionWithNoNetwork(t *testing.T) {
	h := newHarness(t)
	h.publishPolicy(t)
	a := h.startForExceptions(t)
	web := dialBrowser(t, a)
	waitFor(t, "the device's first exceptions document", 20*time.Second, func() bool { return a.ExceptionSeq() > 0 })

	h.outage.begin()
	t.Cleanup(h.outage.end)

	body := "name,aadhaar\nA Sharma," + synthAadhaar(t) + "\n"
	const target = "https://mail.personal.example/send"
	if resp := web.upload(t, "customers.csv", body, target); resp.Allow {
		t.Fatalf("not blocked to begin with: %+v", resp)
	}

	policies, err := h.env.DB.ListPolicies(t.Context(), h.tenant.ID)
	if err != nil || len(policies) != 1 {
		t.Fatalf("policies: %v %d", err, len(policies))
	}
	admin, err := h.env.DB.CreateUser(t.Context(), store.User{TenantID: h.tenant.ID, Email: "admin@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	code, err := h.exceptions.GenerateCode(t.Context(), h.tenant.ID, uuid.MustParse(h.identity.DeviceID),
		policies[0].ID, admin.ID, "1h")
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}

	web.next++
	wrong := web.ask(t, browser.Request{ID: web.next, Kind: browser.KindExceptionCode, ExceptionCode: "ABCD-EFGH-JKMN"})
	if wrong.Reason != browser.ReasonExceptionCodeRefused {
		t.Errorf("a made-up code: %+v", wrong)
	}
	web.next++
	ok := web.ask(t, browser.Request{ID: web.next, Kind: browser.KindExceptionCode, ExceptionCode: strings.ToLower(code.Code)})
	if ok.Reason != browser.ReasonExceptionGranted || !strings.Contains(ok.Message, "approved until") {
		t.Fatalf("the issued code: %+v", ok)
	}
	if resp := web.upload(t, "customers.csv", body, target); !resp.Allow {
		t.Errorf("after the code: %+v, want allowed", resp)
	}
	web.next++
	if again := web.ask(t, browser.Request{ID: web.next, Kind: browser.KindExceptionCode, ExceptionCode: code.Code}); again.Reason != browser.ReasonExceptionCodeRefused ||
		!strings.Contains(again.Message, "already been used") {
		t.Errorf("the code typed twice: %+v", again)
	}
}
