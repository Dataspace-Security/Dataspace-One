package agentapi_test

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/store"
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

// getExceptions fetches the device's exceptions document as it would.
func (f *fixture) getExceptions(t *testing.T, cert tls.Certificate, seq int64) (*http.Response, []byte) {
	t.Helper()
	resp, err := f.client(cert).Get(f.httpsrv.URL + protocol.ExceptionsPath + "?seq=" + strconv.FormatInt(seq, 10))
	if err != nil {
		t.Fatalf("GET exceptions: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

// TestAnApprovedExceptionReachesOnlyItsDeviceSigned: the device that asked
// gets a document signed with the key it pinned, naming it and carrying the
// grant; another device of the same tenant gets its own, without it; and an
// unchanged document is not sent twice.
func TestAnApprovedExceptionReachesOnlyItsDeviceSigned(t *testing.T) {
	f := newFixture(t)
	first, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-0")
	if resp, _ := f.getExceptions(t, first, 0); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured = %d, want 503", resp.StatusCode)
	}
	f.server.SetExceptions(exceptions.New(f.env.DB, f.sealer, f.bundles, nil))

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	otherCert, other := f.enroll(t, f.newToken(t, 1), "MACHINE-2")
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)

	req := exceptionReq("exception:k1")
	req.Destination = "Drive.Google.com"
	_, body := f.postApproval(t, cert, req)
	var created protocol.ApprovalStatusResponse
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	approver, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenant.ID, Email: "approver@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.env.DB.ApproveException(t.Context(), f.tenant.ID, store.ApproveExceptionInput{
		ApprovalID: uuid.MustParse(created.ID), DecidedBy: approver.ID, Narrow: true,
	}, time.Now().UTC()); err != nil {
		t.Fatalf("approve: %v", err)
	}

	resp, body := f.getExceptions(t, cert, 0)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch = %d %s", resp.StatusCode, body)
	}
	var signed protocol.SignedExceptionGrants
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatal(err)
	}
	doc, err := signed.Open(pinned, enrolled.DeviceID)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if len(doc.Grants) != 1 || doc.Grants[0].PolicyID != req.PolicyID ||
		len(doc.Grants[0].Domains) != 1 || doc.Grants[0].Domains[0] != "drive.google.com" ||
		len(doc.Grants[0].Users) != 1 || doc.Grants[0].Users[0] != "alice" {
		t.Errorf("grants = %+v", doc.Grants)
	}
	// It is not good for the other device, even under the same key.
	if _, err := signed.Open(pinned, other.DeviceID); err == nil {
		t.Error("one device's document opened as another's")
	}

	// Held and current: nothing to send.
	if resp, _ := f.getExceptions(t, cert, doc.Seq); resp.StatusCode != http.StatusNoContent {
		t.Errorf("unchanged = %d, want 204", resp.StatusCode)
	}

	// The other device's own document carries nothing of it, and a
	// different code key.
	_, body = f.getExceptions(t, otherCert, 0)
	var otherSigned protocol.SignedExceptionGrants
	if err := json.Unmarshal(body, &otherSigned); err != nil {
		t.Fatal(err)
	}
	otherDoc, err := otherSigned.Open(pinned, other.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherDoc.Grants) != 0 || len(otherDoc.Decisions) != 0 || string(otherDoc.CodeKey) == string(doc.CodeKey) {
		t.Errorf("other device's document = %+v", otherDoc)
	}

	// No certificate, no document.
	if resp, err := f.client().Get(f.httpsrv.URL + protocol.ExceptionsPath); err == nil && resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous fetch = %d", resp.StatusCode)
	}
}
