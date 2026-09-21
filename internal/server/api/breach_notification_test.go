package api_test

import (
	"context"
	"net/http"
	"testing"
)

func TestBreachNotificationRequiresAuditorOrAdmin(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	path := "/api/v1/incidents/" + incidentID.String() + "/breach-notification"

	if rec := f.do(t, http.MethodGet, path, "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst: status = %d, want 403", rec.Code)
	}

	for _, tok := range []string{"token-a", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, path, tok)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200 (body %s)", tok, rec.Code, rec.Body)
		}
	}
}

func TestBreachNotificationIncludesTheIncidentAndItsEvents(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA,
		[]byte(`[{"detector":"aadhaar","redacted":"XXXXXXXX9012","count":3}]`))

	rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+incidentID.String()+"/breach-notification", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd == "" {
		t.Error("no Content-Disposition header -- this should download as a file")
	}

	body := rec.Body.String()
	for _, want := range []string{
		incidentID.String(), "alpha-bank", "high",
		"NOT A FINAL SUBMISSION", "TO COMPLETE",
	} {
		if !contains(body, want) {
			t.Errorf("draft missing %q", want)
		}
	}
	// The evidence (the redacted matched value itself) must never appear:
	// this document goes to counsel or a regulator, and the whole point of
	// the evidence gate is that not everyone who can see an incident can
	// see what it matched.
	if contains(body, "XXXXXXXX9012") {
		t.Error("draft leaked evidence content")
	}
}

func TestBreachNotificationIsAudited(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+incidentID.String()+"/breach-notification", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'incident.breach_notification_draft'
		  and target_type = 'incident' and target_id = $2 and actor_email = $3`,
		f.tenantA.ID, incidentID.String(), "admin@alpha.example").Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if count != 1 {
		t.Errorf("incident.breach_notification_draft appears %d times, want 1", count)
	}
}

func TestBreachNotificationOnAnUnknownIncidentIs404(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/incidents/00000000-0000-0000-0000-000000000000/breach-notification", "token-a")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// TestBreachNotificationDoesNotCrossTenants. Tenant B asking for tenant A's
// incident id gets 404, not tenant A's data -- RLS makes the row simply not
// exist from tenant B's own connection.
func TestBreachNotificationDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+incidentID.String()+"/breach-notification", "token-b")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 -- tenant B must not read tenant A's incident", rec.Code)
	}
}
