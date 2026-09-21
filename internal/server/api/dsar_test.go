package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/google/uuid"
)

// seedSubjectEvent ingests one event attributed to identifier in tenant,
// creating an incident too, and returns the incident id.
func seedSubjectEvent(t *testing.T, f *fixture, tenant store.Tenant, identifier string) uuid.UUID {
	t.Helper()
	ctx := context.Background()

	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}

	result, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser: identifier,
		Verdict:   "block", Enforced: true,
		DedupeKey:      "dsar-api-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}
	return *result.IncidentID
}

func TestDSARExportRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	identifier := "subject-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	for _, tok := range []string{"token-a-analyst", "token-a-auditor"} {
		rec := f.postJSON(t, "/api/v1/dsar/export", tok, map[string]any{"identifier": identifier})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403 -- a DSAR export is a dossier on a named "+
				"person, narrower and more sensitive than the audit log the auditor role "+
				"already reads", tok, rec.Code)
		}
	}

	rec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin: status = %d, want 200 (body %s)", rec.Code, rec.Body)
	}
}

func TestDSARExportRequiresAnIdentifier(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": ""})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for an empty identifier", rec.Code)
	}

	rec = f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": "   "})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for a whitespace-only identifier", rec.Code)
	}
}

func TestDSARExportFindsEventsAndIncidentsForTheIdentifier(t *testing.T) {
	f := newFixture(t)
	identifier := "subject-" + uuid.NewString() + "@alpha.example"
	incidentID := seedSubjectEvent(t, f, f.tenantA, identifier)

	rec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	var body struct {
		Identifier   string `json:"identifier"`
		CoverageNote string `json:"coverage_note"`
		Events       []struct {
			ActorUser string `json:"actor_user"`
		} `json:"events"`
		Incidents []struct {
			ID string `json:"id"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body.Identifier != identifier {
		t.Errorf("identifier = %q, want %q", body.Identifier, identifier)
	}
	if body.CoverageNote == "" {
		t.Error("coverage_note is empty")
	}
	if len(body.Events) != 1 || body.Events[0].ActorUser != identifier {
		t.Errorf("events = %+v, want one event with actor %q", body.Events, identifier)
	}
	if len(body.Incidents) != 1 || body.Incidents[0].ID != incidentID.String() {
		t.Errorf("incidents = %+v, want the one incident %s", body.Incidents, incidentID)
	}
}

// TestDSARExportIsAudited: a DSAR export assembles a dossier on a named
// colleague, and that is itself the kind of action the audit log exists to
// record -- see requireAuditor's own reasoning for why reading it is a
// governance function.
func TestDSARExportIsAudited(t *testing.T) {
	f := newFixture(t)
	identifier := "subject-" + uuid.NewString() + "@alpha.example"

	rec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'dsar.export' and target_id = $2 and actor_email = $3`,
		f.tenantA.ID, identifier, "admin@alpha.example").Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if count != 1 {
		t.Errorf("dsar.export appears %d times in the audit log, want 1", count)
	}
}

// TestDSARExportDoesNotCrossTenants. Tenant B's admin asking about tenant A's
// employee gets an empty dossier, not tenant A's data -- RLS, not a
// permission check, is what makes that true.
func TestDSARExportDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	identifier := "subject-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	rec := f.postJSON(t, "/api/v1/dsar/export", "token-b", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	var body struct {
		Events    []json.RawMessage `json:"events"`
		Incidents []json.RawMessage `json:"incidents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Events) != 0 || len(body.Incidents) != 0 {
		t.Errorf("tenant B's export saw tenant A's data: %d events, %d incidents",
			len(body.Events), len(body.Incidents))
	}
}
