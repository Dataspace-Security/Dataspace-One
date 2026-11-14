package agentapi_test

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// postApproval files an approval request as the enrolled device.
func (f *fixture) postApproval(t *testing.T, cert tls.Certificate, req protocol.ApprovalRequest) (*http.Response, []byte) {
	t.Helper()
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/approvals", req)
	return resp, body
}

// getApprovalStatus polls one approval request's status as the enrolled device.
func (f *fixture) getApprovalStatus(t *testing.T, cert tls.Certificate, id string) (*http.Response, []byte) {
	t.Helper()
	resp, err := f.client(cert).Get(f.httpsrv.URL + "/api/agent/v1/approvals/" + id)
	if err != nil {
		t.Fatalf("GET approval status: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, body
}

func TestCreateApprovalRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/approvals", protocol.ApprovalRequest{
		DedupeKey: "k", Channel: "ai_prompt", Message: "m",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

func TestApprovalStatusRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, err := f.client().Get(f.httpsrv.URL + "/api/agent/v1/approvals/" + uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestCreateApprovalFilesAPendingRequest: a fresh request, and its status
// poll, both agree it is pending.
func TestCreateApprovalFilesAPendingRequest(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, body := f.postApproval(t, cert, protocol.ApprovalRequest{
		DedupeKey: "hash-1", Channel: "ai_prompt", ActorUser: "alice",
		Message: "paste the Q3 forecast into ChatGPT",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var created protocol.ApprovalStatusResponse
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if created.Status != protocol.ApprovalStatusPending {
		t.Errorf("status = %q, want pending", created.Status)
	}

	statusResp, statusBody := f.getApprovalStatus(t, cert, created.ID)
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("status poll = %d, body %s", statusResp.StatusCode, statusBody)
	}
	var polled protocol.ApprovalStatusResponse
	if err := json.Unmarshal(statusBody, &polled); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if polled.ID != created.ID || polled.Status != protocol.ApprovalStatusPending {
		t.Errorf("polled = %+v, want id %s pending", polled, created.ID)
	}
}

// TestCreateApprovalDedupesARetry: the agent retrying the same content while
// nothing has decided it yet gets the same request id back, not a new one.
func TestCreateApprovalDedupesARetry(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	req := protocol.ApprovalRequest{DedupeKey: "hash-retry", Channel: "ai_prompt", Message: "m"}
	_, firstBody := f.postApproval(t, cert, req)
	var first protocol.ApprovalStatusResponse
	if err := json.Unmarshal(firstBody, &first); err != nil {
		t.Fatal(err)
	}

	_, secondBody := f.postApproval(t, cert, req)
	var second protocol.ApprovalStatusResponse
	if err := json.Unmarshal(secondBody, &second); err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Errorf("retry got id %s, want the same request %s", second.ID, first.ID)
	}
}

func TestCreateApprovalRejectsAnEmptyMessage(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, _ := f.postApproval(t, cert, protocol.ApprovalRequest{DedupeKey: "k", Channel: "ai_prompt"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestApprovalStatusUnknownIDIsNotFound(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, _ := f.getApprovalStatus(t, cert, uuid.NewString())
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

// TestApprovalStatusDeviceComesFromTheCertificate: one device polling
// another's approval request id must see 404, the same protection
// TestCommandResultDeviceComesFromTheCertificate gives command ids.
func TestApprovalStatusDeviceComesFromTheCertificate(t *testing.T) {
	f := newFixture(t)
	certA, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-B")

	_, body := f.postApproval(t, certA, protocol.ApprovalRequest{
		DedupeKey: "hash-a", Channel: "ai_prompt", Message: "m",
	})
	var created protocol.ApprovalStatusResponse
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}

	resp, _ := f.getApprovalStatus(t, certB, created.ID)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404 -- device B read device A's approval status", resp.StatusCode)
	}
}

// TestApprovalStatusReflectsADecision: once the console decides, the agent's
// next poll sees it.
func TestApprovalStatusReflectsADecision(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	_, body := f.postApproval(t, cert, protocol.ApprovalRequest{
		DedupeKey: "hash-decide", Channel: "ai_prompt", Message: "m",
	})
	var created protocol.ApprovalStatusResponse
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	requestID := uuid.MustParse(created.ID)

	admin, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenant.ID, Email: "admin-" + uuid.NewString() + "@bank.example", Role: "admin",
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := f.env.DB.DecideApprovalRequest(t.Context(), f.tenant.ID, requestID, true, admin.ID, "looks fine"); err != nil {
		t.Fatalf("decide: %v", err)
	}

	resp, statusBody := f.getApprovalStatus(t, cert, created.ID)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status poll = %d, body %s", resp.StatusCode, statusBody)
	}
	var polled protocol.ApprovalStatusResponse
	if err := json.Unmarshal(statusBody, &polled); err != nil {
		t.Fatal(err)
	}
	if polled.Status != protocol.ApprovalStatusApproved {
		t.Errorf("status = %q, want approved", polled.Status)
	}
	if polled.Note != "looks fine" {
		t.Errorf("note = %q, want %q", polled.Note, "looks fine")
	}
}
