package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

func (f *fixture) putTicketing(t *testing.T, token string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/ticketing", bytes.NewReader(raw))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func (f *fixture) createTicket(t *testing.T, token, incidentID string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = httptest.NewRequest(http.MethodPost, "/api/v1/incidents/"+incidentID+"/ticket", bytes.NewReader(raw))
	} else {
		r = httptest.NewRequest(http.MethodPost, "/api/v1/incidents/"+incidentID+"/ticket", nil)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, r)
	return rec
}

func ticketingDest(name, url string) map[string]any {
	return map[string]any{"name": name, "url": url, "secret": "s3cr3t"}
}

// --- SSRF and validation, the same properties siem_test.go proves for its
// own destination shape ------------------------------------------------

func TestTicketingInternalDestinationsAreRefusedOnTheHostedService(t *testing.T) {
	f := newFixture(t)

	for _, target := range []string{
		"https://169.254.169.254/webhook",
		"https://10.0.0.5/webhook",
		"https://127.0.0.1:9200/webhook",
	} {
		rec := f.putTicketing(t, "token-a", ticketingDest("jira", target))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400; the control plane would connect to it", target, rec.Code)
		}
	}
}

func TestTicketingPlaintextWebhooksAreRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.putTicketing(t, "token-a", ticketingDest("jira", "http://tickets.bank.example/webhook"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestTicketingBadURLIsRejected(t *testing.T) {
	f := newFixture(t)
	rec := f.putTicketing(t, "token-a", ticketingDest("jira", "not a url"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// --- CRUD, roles, secrecy, audit, tenant isolation -------------------------

func TestOnlyAdminsCanChangeTicketingDestinations(t *testing.T) {
	f := newFixture(t)
	body := ticketingDest("jira", "https://tickets.bank.example/webhook")

	if rec := f.putTicketing(t, "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst PUT: status = %d, want 403", rec.Code)
	}
	if rec := f.putTicketing(t, "token-a-auditor", body); rec.Code != http.StatusForbidden {
		t.Errorf("auditor PUT: status = %d, want 403", rec.Code)
	}
	if rec := f.putTicketing(t, "token-a", body); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT: status = %d, body %s", rec.Code, rec.Body)
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/ticketing/jira", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst DELETE: status = %d, want 403", rec.Code)
	}
}

// Any authenticated role may list -- the secret is never in the response,
// the same reasoning handleListSIEMDestinations already applies.
func TestAnyRoleCanListTicketingDestinations(t *testing.T) {
	f := newFixture(t)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/webhook"))

	for _, tok := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, "/api/v1/ticketing", tok)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", tok, rec.Code)
		}
		if body := rec.Body.String(); contains(body, "s3cr3t") {
			t.Errorf("%s: response leaked the secret: %s", tok, body)
		}
	}
}

func TestTicketingSecretIsNeverReadableBack(t *testing.T) {
	f := newFixture(t)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/webhook"))

	rec := f.do(t, http.MethodGet, "/api/v1/ticketing", "token-a")
	body := decode(t, rec.Body)
	dests, _ := body["destinations"].([]any)
	if len(dests) != 1 {
		t.Fatalf("expected 1 destination, got %d", len(dests))
	}
	first, _ := dests[0].(map[string]any)
	if _, ok := first["secret"]; ok {
		t.Error("the secret field was present in the response")
	}
	if _, ok := first["secret_sealed"]; ok {
		t.Error("the sealed secret was present in the response")
	}
}

func TestOneTenantCannotSeeAnothersTicketingDestinations(t *testing.T) {
	f := newFixture(t)
	f.putTicketing(t, "token-a", ticketingDest("alpha-jira", "https://tickets.bank.example/webhook"))

	rec := f.do(t, http.MethodGet, "/api/v1/ticketing", "token-b")
	body := decode(t, rec.Body)
	dests, _ := body["destinations"].([]any)
	if len(dests) != 0 {
		t.Fatalf("tenant B sees %d of tenant A's ticketing destinations", len(dests))
	}
}

func TestConfiguringATicketingDestinationIsAudited(t *testing.T) {
	f := newFixture(t)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/webhook"))

	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'ticketing.configure'
		  and target_type = 'ticketing_destination' and target_id = 'jira'`,
		f.tenantA.ID).Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if count != 1 {
		t.Errorf("ticketing.configure appears %d times, want 1", count)
	}
}

func TestAutoFileTicketRoundTripsThroughThePutAndListEndpoints(t *testing.T) {
	f := newFixture(t)

	rec := f.putTicketing(t, "token-a", map[string]any{
		"name": "jira", "url": "https://tickets.bank.example/webhook",
		"secret": "s3cr3t", "auto_file_ticket": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put: status = %d, body %s", rec.Code, rec.Body)
	}
	saved := decode(t, rec.Body)
	if on, _ := saved["auto_file_ticket"].(bool); !on {
		t.Errorf("PUT response auto_file_ticket = %v, want true", saved["auto_file_ticket"])
	}

	list := f.do(t, http.MethodGet, "/api/v1/ticketing", "token-a")
	body := decode(t, list.Body)
	dests, _ := body["destinations"].([]any)
	if len(dests) != 1 {
		t.Fatalf("expected 1 destination, got %d", len(dests))
	}
	first, _ := dests[0].(map[string]any)
	if on, _ := first["auto_file_ticket"].(bool); !on {
		t.Errorf("listed destination auto_file_ticket = %v, want true", first["auto_file_ticket"])
	}

	// A PUT that omits the field is the same "wholesale replace" contract
	// enabled already has: it resets to false rather than leaving the prior
	// value in place.
	rec = f.putTicketing(t, "token-a", map[string]any{
		"name": "jira", "url": "https://tickets.bank.example/webhook",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put without the field: status = %d, body %s", rec.Code, rec.Body)
	}
	saved = decode(t, rec.Body)
	if on, _ := saved["auto_file_ticket"].(bool); on {
		t.Error("a PUT that omitted auto_file_ticket should reset it to false, not leave it on")
	}
}

// --- Create ticket: role gate, destination selection, 404s -----------------

func TestCreateTicketRequiresNonAuditorRole(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/webhook"))

	if rec := f.createTicket(t, "token-a-auditor", incidentID.String(), nil); rec.Code != http.StatusForbidden {
		t.Errorf("auditor: status = %d, want 403", rec.Code)
	}
}

func TestCreateTicketOnAnUnknownIncidentIs404(t *testing.T) {
	f := newFixture(t)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/webhook"))

	rec := f.createTicket(t, "token-a", "00000000-0000-0000-0000-000000000000", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestCreateTicketDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/webhook"))

	rec := f.createTicket(t, "token-b", incidentID.String(), nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 -- tenant B must not file a ticket against tenant A's incident", rec.Code)
	}
}

func TestCreateTicketWithNoDestinationConfiguredIsRejected(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.createTicket(t, "token-a", incidentID.String(), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body %s", rec.Code, rec.Body)
	}
}

func TestCreateTicketWithMultipleDestinationsRequiresOneNamed(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	f.putTicketing(t, "token-a", ticketingDest("jira", "https://tickets.bank.example/jira"))
	f.putTicketing(t, "token-a", ticketingDest("servicenow", "https://tickets.bank.example/snow"))

	if rec := f.createTicket(t, "token-a", incidentID.String(), nil); rec.Code != http.StatusBadRequest {
		t.Errorf("with no destination named, status = %d, want 400", rec.Code)
	}
	if rec := f.createTicket(t, "token-a", incidentID.String(), map[string]any{"destination": "not-configured"}); rec.Code != http.StatusBadRequest {
		t.Errorf("with an unknown destination named, status = %d, want 400", rec.Code)
	}
}

// --- Real delivery: needs a fixture whose reach policy allows the loopback
// httptest server the webhook receiver runs on -------------------------

func newTicketingFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) { o.SIEMReach = siem.ReachPrivate })
}

func TestCreateTicketDeliversToTheSoleEnabledDestination(t *testing.T) {
	f := newTicketingFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	got := make(chan map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		got <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if rec := f.putTicketing(t, "token-a", ticketingDest("jira", srv.URL)); rec.Code != http.StatusOK {
		t.Fatalf("configure destination: status = %d, body %s", rec.Code, rec.Body)
	}

	rec := f.createTicket(t, "token-a", incidentID.String(), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("ok = %v, want true (body %v)", body["ok"], body)
	}
	if body["destination"] != "jira" {
		t.Errorf("destination = %v, want jira", body["destination"])
	}

	payload := <-got
	ticket, _ := payload["ticket"].(map[string]any)
	if ticket == nil {
		t.Fatal("the delivered payload carried no ticket field")
	}
	if ticket["incident_id"] != incidentID.String() {
		t.Errorf("delivered incident_id = %v, want %s", ticket["incident_id"], incidentID)
	}
	if ticket["requested_by"] != "admin@alpha.example" {
		t.Errorf("requested_by = %v, want the calling admin's email", ticket["requested_by"])
	}

	// The store's own health fields advanced too.
	dests, err := f.env.DB.ListTicketingDestinations(context.Background(), f.tenantA.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(dests) != 1 || dests[0].TicketsCreated != 1 {
		t.Errorf("tickets_created after one successful delivery = %+v, want 1", dests)
	}
}

func TestCreateTicketAgainstAFailingReceiverReportsFailure(t *testing.T) {
	f := newTicketingFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	f.putTicketing(t, "token-a", ticketingDest("jira", srv.URL))

	rec := f.createTicket(t, "token-a", incidentID.String(), nil)
	// The HTTP call itself succeeds (200) -- the failure is inside the body,
	// the same "see the failure now" shape handleTestSIEMDestination uses,
	// not an opaque 500 from this endpoint.
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 with ok:false in the body", rec.Code)
	}
	body := decode(t, rec.Body)
	if ok, _ := body["ok"].(bool); ok {
		t.Fatal("ok = true against a receiver that answered 500")
	}
	if body["error"] == "" || body["error"] == nil {
		t.Error("no error message was reported")
	}

	dests, err := f.env.DB.ListTicketingDestinations(context.Background(), f.tenantA.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(dests) != 1 || dests[0].LastError == "" {
		t.Errorf("a failed delivery was not recorded: %+v", dests)
	}
}

func TestCreateTicketIsAudited(t *testing.T) {
	f := newTicketingFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	f.putTicketing(t, "token-a", ticketingDest("jira", srv.URL))

	f.createTicket(t, "token-a", incidentID.String(), nil)

	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'incident.ticket_created'
		  and target_type = 'incident' and target_id = $2`,
		f.tenantA.ID, incidentID.String()).Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if count != 1 {
		t.Errorf("incident.ticket_created appears %d times, want 1", count)
	}
}

// Mirrors siem_test.go's own proof for Forwarder.destination(): a
// destination configured with a signing secret must fail closed, not send
// unsigned, when the server has no sealer to open it with. The destination
// is configured through an ordinary fixture (so the secret really is
// sealed), then a second server instance -- same store, no sealer -- stands
// in for a deployment running without one at delivery time.
func TestCreateTicketFailsClosedWithNoSealerConfigured(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.SIEMReach = siem.ReachPrivate })
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f.putTicketing(t, "token-a", ticketingDest("jira", srv.URL))

	userA, err := f.env.DB.UserByEmail(context.Background(), f.tenantA.ID, "admin@alpha.example")
	if err != nil {
		t.Fatalf("look up admin user: %v", err)
	}

	unsealed := *f
	unsealed.server = api.New(f.env.DB, api.Options{
		Auth: stubVerifier{"token-a": {
			UserID: userA.ID, TenantID: f.tenantA.ID, Email: userA.Email, Role: "admin",
		}},
		SIEMReach:       siem.ReachPrivate,
		DevTokenEnabled: true,
		AgentURL:        testAgentURL,
		Log:             slog.New(slog.DiscardHandler),
	})

	rec := unsealed.createTicket(t, "token-a", incidentID.String(), nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body %s)", rec.Code, rec.Body)
	}
	if hit {
		t.Error("the webhook receiver was called -- a ticket went out unsigned instead of being refused")
	}
}

func TestCreateTicketPicksTheNamedDestinationAmongSeveral(t *testing.T) {
	f := newTicketingFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	var jiraHit, snowHit bool
	jira := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jiraHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer jira.Close()
	snow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snowHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer snow.Close()

	f.putTicketing(t, "token-a", ticketingDest("jira", jira.URL))
	f.putTicketing(t, "token-a", ticketingDest("servicenow", snow.URL))

	rec := f.createTicket(t, "token-a", incidentID.String(), map[string]any{"destination": "servicenow"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if jiraHit {
		t.Error("the unnamed destination received the request")
	}
	if !snowHit {
		t.Error("the named destination never received the request")
	}
}
