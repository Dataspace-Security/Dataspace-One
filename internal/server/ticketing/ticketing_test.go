package ticketing_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/google/uuid"
)

func testTicket() ticketing.Ticket {
	return ticketing.Ticket{
		TenantSlug: "acme", IncidentID: uuid.New(), Severity: "high", Status: "open",
		RiskScore: 82, Channel: "usb", ActorUser: "jdoe",
		Summary: "3 Aadhaar matches, label RESTRICTED", EventCount: 3,
		FirstSeen: time.Now().Add(-time.Hour), LastSeen: time.Now(),
		RequestedBy: "analyst@acme.example",
	}
}

func TestCreateTicketDeliversASignedPayload(t *testing.T) {
	secret := []byte("shared-secret")
	type received struct {
		body      []byte
		signature string
		timestamp string
		userAgent string
	}
	got := make(chan received, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{
			body: body, signature: r.Header.Get("X-Dataspace-Signature"),
			timestamp: r.Header.Get("X-Dataspace-Timestamp"), userAgent: r.Header.Get("User-Agent"),
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	dest := ticketing.Destination{Name: "jira", URL: srv.URL, Secret: secret, Reach: siem.ReachPrivate}
	if err := ticketing.CreateTicket(context.Background(), dest, testTicket()); err != nil {
		t.Fatalf("CreateTicket: %v", err)
	}

	r := <-got
	if r.timestamp == "" || r.signature == "" {
		t.Fatal("the delivery carried no signature")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(r.timestamp))
	mac.Write([]byte{'.'})
	mac.Write(r.body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if r.signature != want {
		t.Errorf("signature = %s, want %s", r.signature, want)
	}
	if r.userAgent == "" {
		t.Error("no User-Agent header was sent")
	}

	var payload struct {
		Ticket ticketing.Ticket `json:"ticket"`
	}
	if err := json.Unmarshal(r.body, &payload); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if payload.Ticket.Severity != "high" || payload.Ticket.RequestedBy != "analyst@acme.example" {
		t.Errorf("payload did not carry the ticket fields: %+v", payload.Ticket)
	}
}

func TestCreateTicketWithNoSecretSendsNoSignature(t *testing.T) {
	got := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dest := ticketing.Destination{Name: "jira", URL: srv.URL, Reach: siem.ReachPrivate}
	if err := ticketing.CreateTicket(context.Background(), dest, testTicket()); err != nil {
		t.Fatalf("CreateTicket: %v", err)
	}

	h := <-got
	if h.Get("X-Dataspace-Signature") != "" {
		t.Error("a signature was sent with no secret configured")
	}
}

// TestAFailingReceiverIsAnError, the same reasoning SIEM's own webhook sink
// test states: a "create ticket" that reports success while the destination
// answered 500 tells an analyst a ticket exists when none does.
func TestAFailingReceiverIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dest := ticketing.Destination{Name: "jira", URL: srv.URL, Reach: siem.ReachPrivate}
	if err := ticketing.CreateTicket(context.Background(), dest, testTicket()); err == nil {
		t.Error("a 500 from the receiver was treated as success")
	}
}

func TestPlaintextWebhookIsRefusedOnThePublicPolicy(t *testing.T) {
	dest := ticketing.Destination{Name: "jira", URL: "http://tickets.bank.example/webhook", Reach: siem.ReachPublic}
	if err := ticketing.CreateTicket(context.Background(), dest, testTicket()); err == nil {
		t.Error("a plaintext webhook was accepted on the public reach policy")
	}
}

func TestPlaintextWebhookIsAllowedOnThePrivatePolicy(t *testing.T) {
	got := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// srv.URL is already http://, matching the customer-hosted policy's own
	// allowance for a SOC that legitimately sits inside a private network.
	dest := ticketing.Destination{Name: "jira", URL: srv.URL, Reach: siem.ReachPrivate}
	if err := ticketing.CreateTicket(context.Background(), dest, testTicket()); err != nil {
		t.Fatalf("CreateTicket: %v", err)
	}
	select {
	case <-got:
	default:
		t.Fatal("the destination never received the request")
	}
}

// TestTheGuardRunsAtConnectTime mirrors siem's own test of the same
// property: the SSRF check lives in the dialer's Control hook, on the
// address actually being connected to, not on the URL string.
func TestTheGuardRunsAtConnectTime(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dest := ticketing.Destination{Name: "jira", URL: srv.URL, Reach: siem.ReachPublic}
	err := ticketing.CreateTicket(context.Background(), dest, testTicket())
	if err == nil {
		t.Fatal("a delivery to loopback succeeded under the public reach policy")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("err = %v, want it to name the reason", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached bool
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer final.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	dest := ticketing.Destination{Name: "jira", URL: redirector.URL, Reach: siem.ReachPrivate}
	err := ticketing.CreateTicket(context.Background(), dest, testTicket())
	if reached {
		t.Error("the redirect was followed to a URL the tenant did not configure")
	}
	if err == nil {
		t.Error("following a redirect that was not actually followed should still not read as success")
	}
}

func TestCreateTicketDoesNotHangOnAnUnresponsiveReceiver(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	defer srv.Close()
	// Closed explicitly in both branches below, before srv.Close() runs (its
	// own defer, registered after this comment, fires first): srv.Close()
	// waits for the handler goroutine above to return, and that handler only
	// returns once block is closed. A bare `defer close(block)` registered
	// here would run *after* srv.Close() (defers are LIFO), leaving the
	// handler still blocked when Close() runs -- httptest.Server.Close()
	// then forces a slow, logged teardown for a connection it cannot
	// cleanly wait out, rather than closing promptly.

	dest := ticketing.Destination{Name: "jira", URL: srv.URL, Reach: siem.ReachPrivate}

	done := make(chan error, 1)
	go func() { done <- ticketing.CreateTicket(context.Background(), dest, testTicket()) }()

	select {
	case err := <-done:
		close(block)
		if err == nil {
			t.Fatal("an unresponsive receiver returned success")
		}
	case <-time.After(15 * time.Second):
		close(block)
		t.Fatal("CreateTicket did not time out against an unresponsive receiver")
	}
}
