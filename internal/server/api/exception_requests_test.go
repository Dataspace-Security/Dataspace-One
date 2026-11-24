package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// An exception request filed from a device reaches the console's Exception
// requests queue with the person's reason, the time box, and the policy it
// is about -- and the decided history keeps all three.
func TestExceptionRequestsReachTheQueueWithReasonAndDuration(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	policyID, _ := f.policy(t, "No customer data to personal Drive", true)
	pid := uuid.MustParse(policyID)

	filed, err := f.env.DB.CreateExceptionRequest(ctx, f.tenantA.ID, f.firstDevice(t), store.ExceptionRequest{
		DedupeKey: "exception:abc", Channel: "browser_upload", ActorUser: "alice",
		Message: "customers.csv to drive.google.com — Exception to “No customer data to personal Drive”",
		Reason:  "Sending the reconciliation to the auditor", Duration: "1d", PolicyID: &pid,
	})
	if err != nil {
		t.Fatalf("create exception request: %v", err)
	}
	// The same person on the same device asking again while it is pending
	// gets the same row. (Someone else, or nobody named, files their own:
	// see store's TestDifferentPeopleOnOneDeviceGetTheirOwnRequests.)
	again, err := f.env.DB.CreateExceptionRequest(ctx, f.tenantA.ID, f.firstDevice(t), store.ExceptionRequest{
		DedupeKey: "exception:abc", Channel: "browser_upload", ActorUser: "alice", Message: "m",
		Reason: "Sending the reconciliation to the auditor", Duration: "1d", PolicyID: &pid,
	})
	if err != nil || again.ID != filed.ID || !again.Deduped {
		t.Fatalf("second ask = %+v, %v; want the first request back", again, err)
	}
	// An ordinary approval sits beside it in the same queue.
	f.createApproval(t, "approval-beside")

	rec := f.sendJSON(t, http.MethodGet, "/api/v1/approvals", "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Approvals []store.ApprovalRequest `json:"approvals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	var got *store.ApprovalRequest
	kinds := map[string]int{}
	for i, a := range body.Approvals {
		kinds[a.Kind]++
		if a.ID == filed.ID {
			got = &body.Approvals[i]
		}
	}
	if got == nil {
		t.Fatalf("the exception request is not in the queue: %s", rec.Body)
	}
	if got.Kind != "exception" || got.Reason != "Sending the reconciliation to the auditor" ||
		got.Duration != "1d" || got.PolicyName != "No customer data to personal Drive" ||
		got.PolicyID == nil || *got.PolicyID != pid {
		t.Errorf("queued request = %+v", got)
	}
	if kinds["exception"] != 1 || kinds["approval"] != 1 {
		t.Errorf("kinds in the queue = %v, want one of each", kinds)
	}

	// Another tenant sees none of it.
	other := f.sendJSON(t, http.MethodGet, "/api/v1/approvals", "token-b", nil)
	var otherBody struct {
		Approvals []store.ApprovalRequest `json:"approvals"`
	}
	_ = json.Unmarshal(other.Body.Bytes(), &otherBody)
	if len(otherBody.Approvals) != 0 {
		t.Errorf("tenant B sees %d requests", len(otherBody.Approvals))
	}

	if rec := f.postJSON(t, "/api/v1/approvals/"+filed.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true, "note": "for this week only"}); rec.Code != http.StatusOK {
		t.Fatalf("decide = %d %s", rec.Code, rec.Body)
	}
	rec = f.sendJSON(t, http.MethodGet, "/api/v1/approvals/decided", "token-a", nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Approvals) != 1 || body.Approvals[0].Kind != "exception" ||
		body.Approvals[0].Reason == "" || body.Approvals[0].Duration != "1d" ||
		body.Approvals[0].DecidedByEmail == "" {
		t.Errorf("decided = %+v", body.Approvals)
	}
}

func TestTheDatabaseRefusesAnExceptionWithoutAReasonOrTimeBox(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for name, in := range map[string]store.ExceptionRequest{
		"no time box":  {DedupeKey: "x1", Channel: "ai_prompt", Message: "m", Reason: "a good reason"},
		"bad time box": {DedupeKey: "x2", Channel: "ai_prompt", Message: "m", Reason: "a good reason", Duration: "1y"},
	} {
		if _, err := f.env.DB.CreateExceptionRequest(ctx, f.tenantA.ID, f.firstDevice(t), in); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
}

func TestCorporateDomainsAreATenantSettingCompiledIntoTheBundle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	if rec := f.do(t, http.MethodGet, "/api/v1/corporate-domains", "token-a"); rec.Code != http.StatusOK ||
		len(decode(t, rec.Body)["corporate_domains"].([]any)) != 0 {
		t.Fatalf("initial GET = %d %s", rec.Code, rec.Body)
	}
	put := func(token string, domains ...string) int {
		return f.sendJSON(t, http.MethodPut, "/api/v1/corporate-domains", token,
			map[string]any{"corporate_domains": domains}).Code
	}
	if code := put("token-a-analyst", "alpha.example"); code != http.StatusForbidden {
		t.Errorf("analyst PUT = %d, want 403", code)
	}
	for _, bad := range []string{"gmail.com", "not a domain"} {
		if code := put("token-a", bad); code != http.StatusBadRequest {
			t.Errorf("PUT %q = %d, want 400", bad, code)
		}
	}
	if code := put("token-a", "Alpha.Example", "*.alpha-group.example", "alpha.example"); code != http.StatusOK {
		t.Fatalf("admin PUT = %d", code)
	}
	got := decode(t, f.do(t, http.MethodGet, "/api/v1/corporate-domains", "token-a").Body)["corporate_domains"].([]any)
	if len(got) != 2 || got[0] != "*.alpha-group.example" || got[1] != "alpha.example" {
		t.Errorf("stored = %v, want normalised and de-duplicated", got)
	}
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/corporate-domains", "token-b").Body)["corporate_domains"].([]any); len(other) != 0 {
		t.Errorf("tenant A's domains reached tenant B: %v", other)
	}

	f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{})
	var payload []byte
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select payload from policy_bundles where tenant_id = $1 order by version desc limit 1`,
		f.tenantA.ID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var b policy.Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.CorporateDomains) != 2 || b.CorporateDomains[1] != "alpha.example" {
		t.Errorf("bundle corporate_domains = %v", b.CorporateDomains)
	}

	var audited int
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_log where tenant_id = $1 and action = 'corporate_domains.update'`,
		f.tenantA.ID).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("audit rows = %d, %v", audited, err)
	}
}
