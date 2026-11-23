package agentapi_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

func exceptionReq(key string) protocol.ApprovalRequest {
	return protocol.ApprovalRequest{
		Kind: protocol.ApprovalKindException, DedupeKey: key, Channel: "browser_upload", ActorUser: "alice",
		Message: "customers.csv to drive.google.com — Exception to “No PII to personal Drive”",
		Reason:  "Sending the reconciliation to the auditor", Duration: protocol.ExceptionDurationWeek,
		PolicyID: uuid.NewString(),
	}
}

// TestAnExceptionRequestIsFiledIntoTheQueue: the device files it, the
// queue holds it with its reason and time box, and a repeat while it is
// pending is the same request.
func TestAnExceptionRequestIsFiledIntoTheQueue(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.postApproval(t, cert, exceptionReq("exception:k1"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var created protocol.ApprovalStatusResponse
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	if created.Status != protocol.ApprovalStatusPending {
		t.Errorf("status = %q, want pending", created.Status)
	}

	_, body = f.postApproval(t, cert, exceptionReq("exception:k1"))
	var again protocol.ApprovalStatusResponse
	if err := json.Unmarshal(body, &again); err != nil {
		t.Fatal(err)
	}
	if again.ID != created.ID {
		t.Errorf("a repeat filed a second request: %s vs %s", again.ID, created.ID)
	}

	queue, err := f.env.DB.ListPendingApprovals(t.Context(), f.tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 1 {
		t.Fatalf("queue has %d requests, want 1", len(queue))
	}
	q := queue[0]
	if q.Kind != "exception" || q.Reason != "Sending the reconciliation to the auditor" ||
		q.Duration != "1w" || q.PolicyID == nil || q.ActorUser != "alice" {
		t.Errorf("queued = %+v", q)
	}
}

func TestAnExceptionRequestNeedsAReasonATimeBoxAndAKnownKind(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	cases := map[string]func(*protocol.ApprovalRequest){
		"no reason":     func(r *protocol.ApprovalRequest) { r.Reason = "   " },
		"short reason":  func(r *protocol.ApprovalRequest) { r.Reason = "pls" },
		"no time box":   func(r *protocol.ApprovalRequest) { r.Duration = "" },
		"a month":       func(r *protocol.ApprovalRequest) { r.Duration = "30d" },
		"bad policy id": func(r *protocol.ApprovalRequest) { r.PolicyID = "not-a-uuid" },
		"unknown kind":  func(r *protocol.ApprovalRequest) { r.Kind = "waiver" },
		"too long a reason": func(r *protocol.ApprovalRequest) {
			b := make([]byte, protocol.MaxExceptionReasonBytes+1)
			for i := range b {
				b[i] = 'x'
			}
			r.Reason = string(b)
		},
	}
	for name, mutate := range cases {
		req := exceptionReq("exception:" + name)
		mutate(&req)
		if resp, body := f.postApproval(t, cert, req); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d (%s), want 400", name, resp.StatusCode, body)
		}
	}
	queue, err := f.env.DB.ListPendingApprovals(t.Context(), f.tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 0 {
		t.Errorf("%d refused requests reached the queue", len(queue))
	}
}
