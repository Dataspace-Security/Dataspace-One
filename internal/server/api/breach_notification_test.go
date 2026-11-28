package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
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
	incidentID := seedIncidentWithMatches(t, f,
		[]protocol.MatchSummary{{Detector: "aadhaar", Count: 412, Confidence: 0.98}},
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
		// The detection, read from the form ingest really stores.
		"aadhaar", "412 match(es) across 1 event(s)",
	} {
		if !contains(body, want) {
			t.Errorf("draft missing %q", want)
		}
	}
	if contains(body, "No detector matches") {
		t.Errorf("draft dropped the incident's detections:\n%s", body)
	}
	// The device by its hostname, not only its id.
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}
	if devices[0].Hostname != "" && !contains(body, "Device:         "+devices[0].Hostname) {
		t.Errorf("draft does not name the device %q:\n%s", devices[0].Hostname, body)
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

// seedIncidentWithMatches ingests one incident-raising event whose matches are
// stored exactly as ingest stores them, through ingest's own encoder -- so a
// reader that expects some other form fails here, as it did live.
func seedIncidentWithMatches(t *testing.T, f *fixture, matches []protocol.MatchSummary, evidence []byte) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}
	stored, err := ingest.EncodeMatches(matches)
	if err != nil {
		t.Fatalf("encode matches: %v", err)
	}
	result, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser:  "priya@alpha.example",
		ObjectPath: `C:\customers.csv`,
		Label:      "RESTRICTED",
		Verdict:    "block", Enforced: true,
		Matches:        stored,
		Evidence:       evidence,
		DedupeKey:      "breach-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 72, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID
}
