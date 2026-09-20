package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/dataspace-security/dlp/internal/server/store"
)

// The console's half of remote approvals: who may see the queue and decide
// it. Filing a request is the agent's half, tested in internal/server/agentapi;
// these tests create requests directly through the store, the way that
// handler would.

func (f *fixture) createApproval(t *testing.T, dedupeKey string) store.ApprovalRequest {
	t.Helper()
	req, err := f.env.DB.CreateApprovalRequest(context.Background(), f.tenantA.ID, f.firstDevice(t),
		dedupeKey, "ai_prompt", "alice", "paste the Q3 forecast into ChatGPT")
	if err != nil {
		t.Fatalf("create approval request: %v", err)
	}
	return req
}

func TestListApprovalsRequiresAuth(t *testing.T) {
	f := newFixture(t)
	f.createApproval(t, "list-auth")

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a-analyst", http.StatusOK},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodGet, "/api/v1/approvals", tc.token, nil)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestListApprovalsReturnsThePendingQueue(t *testing.T) {
	f := newFixture(t)
	req := f.createApproval(t, "list-queue")

	rec := f.sendJSON(t, http.MethodGet, "/api/v1/approvals", "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	approvals, ok := body["approvals"].([]any)
	if !ok {
		t.Fatalf("no approvals array in response: %s", rec.Body)
	}
	found := false
	for _, a := range approvals {
		entry, ok := a.(map[string]any)
		if ok && entry["id"] == req.ID.String() {
			found = true
		}
	}
	if !found {
		t.Errorf("the request just created is not in the queue: %s", rec.Body)
	}
}

func TestDecideApprovalRequiresAuth(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-auditor", http.StatusForbidden},
	} {
		req := f.createApproval(t, "decide-auth-"+tc.token)
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", tc.token,
			map[string]any{"approve": true})
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestDecideApprovalMalformedIDIsRejected(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/not-a-uuid/decide", "token-a",
		map[string]any{"approve": true})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
}

// TestDecideApprovalRecordsTheOutcome: approving through the console is what
// makes GetApprovalRequest -- and so the agent's next status poll -- report it.
func TestDecideApprovalRecordsTheOutcome(t *testing.T) {
	f := newFixture(t)
	req := f.createApproval(t, "decide-record")

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true, "note": "cleared with legal"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}

	got, err := f.env.DB.GetApprovalRequest(context.Background(), f.tenantA.ID, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalApproved {
		t.Errorf("status = %q, want approved", got.Status)
	}
	if got.Note != "cleared with legal" {
		t.Errorf("note = %q, want %q", got.Note, "cleared with legal")
	}
}

// TestDecideApprovalUnknownIDIsNotFound covers an id that never existed and
// one that was already decided -- the same one-outcome-for-both shape
// CompleteCommand's ErrCommandNotFound gives a forged or repeated command id.
func TestDecideApprovalUnknownIDIsNotFound(t *testing.T) {
	f := newFixture(t)
	req := f.createApproval(t, "decide-unknown")

	first := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": false})
	if first.Code != http.StatusOK {
		t.Fatalf("first decision status = %d: %s", first.Code, first.Body)
	}

	second := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true})
	if second.Code != http.StatusNotFound {
		t.Errorf("second decision on an already-decided request: status = %d, want 404: %s",
			second.Code, second.Body)
	}
}

// TestDecideApprovalOtherTenantsRequestIsNotFound: the same 404-not-403 rule
// the live device query follows for another tenant's device id.
func TestDecideApprovalOtherTenantsRequestIsNotFound(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	devicesB, err := f.env.DB.ListDevices(ctx, f.tenantB.ID)
	if err != nil || len(devicesB) == 0 {
		t.Fatalf("tenant B has no device: %v", err)
	}
	betaReq, err := f.env.DB.CreateApprovalRequest(ctx, f.tenantB.ID, devicesB[0].ID,
		"other-tenant", "ai_prompt", "bob", "message")
	if err != nil {
		t.Fatal(err)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+betaReq.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true})
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestDecideApprovalIsAudited(t *testing.T) {
	f := newFixture(t)
	req := f.createApproval(t, "decide-audit")

	before := f.countAudit(t, "approval.decide")
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "approval.decide") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "approval.decide")
	if detail["approve"] != true {
		t.Errorf("the audit entry does not carry the decision: %v", detail)
	}
}
