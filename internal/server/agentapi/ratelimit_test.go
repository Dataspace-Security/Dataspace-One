package agentapi_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// postEnrollFrom posts a raw enrollment attempt from a given (fake) client
// IP, bypassing f.enroll's own per-test isolation so these tests can put
// several attempts deliberately in the same rate-limit bucket.
func (f *fixture) postEnrollFrom(t *testing.T, ip string, req protocol.EnrollRequest) *http.Response {
	t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, f.httpsrv.URL+"/api/agent/v1/enroll", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Forwarded-For", ip)

	resp, err := f.client().Do(httpReq)
	if err != nil {
		t.Fatalf("POST /api/agent/v1/enroll: %v", err)
	}
	return resp
}

// TestEnrollAttemptsAreThrottledPastTheLimit: the point of the feature. A
// caller guessing enrollment tokens from one source is refused before it
// can keep guessing forever -- the throttle counts requests to the
// endpoint, not failures, so a bad token on every attempt still trips it.
func TestEnrollAttemptsAreThrottledPastTheLimit(t *testing.T) {
	f := newFixture(t)
	f.server.SetEnrollRateLimit(time.Minute, 3)
	ip := "test-" + uuid.NewString()
	_, csr := newCSR(t)

	req := protocol.EnrollRequest{
		EnrollmentToken: "dsdlp_ent_WRONG", MachineID: "M", Hostname: "h", OS: "windows", CSR: csr,
	}

	for i := 1; i <= 3; i++ {
		resp := f.postEnrollFrom(t, ip, req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("attempt %d: status %d, want 403 (still under the limit)", i, resp.StatusCode)
		}
	}

	resp := f.postEnrollFrom(t, ip, req)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("4th attempt: status %d, want 429", resp.StatusCode)
	}
	if retry := resp.Header.Get("Retry-After"); retry == "" {
		t.Error("a 429 with no Retry-After gives the caller nothing to back off by")
	}
}

// TestEnrollRateLimitIsPerSource: tripping the limit for one caller must
// not lock out a different device enrolling around the same time -- that
// would turn one attacker guessing tokens into a denial of service against
// every legitimate rollout.
func TestEnrollRateLimitIsPerSource(t *testing.T) {
	f := newFixture(t)
	f.server.SetEnrollRateLimit(time.Minute, 2)
	token := f.newToken(t, 5)

	attacker := "test-" + uuid.NewString()
	_, badCSR := newCSR(t)
	badReq := protocol.EnrollRequest{
		EnrollmentToken: "dsdlp_ent_WRONG", MachineID: "M", Hostname: "h", OS: "windows", CSR: badCSR,
	}
	for range 3 {
		f.postEnrollFrom(t, attacker, badReq).Body.Close()
	}
	if resp := f.postEnrollFrom(t, attacker, badReq); resp.StatusCode != http.StatusTooManyRequests {
		resp.Body.Close()
		t.Fatalf("setup: attacker source status = %d, want 429", resp.StatusCode)
	}

	other := "test-" + uuid.NewString()
	_, goodCSR := newCSR(t)
	goodReq := protocol.EnrollRequest{
		EnrollmentToken: token, MachineID: "OTHER-MACHINE", Hostname: "h", OS: "windows", CSR: goodCSR,
	}
	resp := f.postEnrollFrom(t, other, goodReq)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("a different source got %d, want 201 -- one throttled caller blocked another",
			resp.StatusCode)
	}
}
