package api_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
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

// --- Erasure: the harder half, see internal/server/store/dsar.go ---------

func TestDSAREraseRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	identifier := "erase-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	for _, tok := range []string{"token-a-analyst", "token-a-auditor"} {
		rec := f.postJSON(t, "/api/v1/dsar/erase", tok, map[string]any{"identifier": identifier})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403 -- erasure is even more consequential "+
				"than the export it requires the same admin role for", tok, rec.Code)
		}
	}

	rec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin: status = %d, want 200 (body %s)", rec.Code, rec.Body)
	}
}

func TestDSAREraseRequiresAnIdentifier(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": ""})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for an empty identifier", rec.Code)
	}
}

// TestDSAREraseActuallyRemovesTheIdentifyingLink proves the endpoint does
// what it claims by reading the effect back through the export path, not
// just trusting the counts the erase response itself reports.
func TestDSAREraseActuallyRemovesTheIdentifyingLink(t *testing.T) {
	f := newFixture(t)
	identifier := "erase-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	eraseRec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": identifier})
	if eraseRec.Code != http.StatusOK {
		t.Fatalf("erase: status = %d, body %s", eraseRec.Code, eraseRec.Body)
	}
	var eraseBody struct {
		Erased struct {
			Events    int `json:"events"`
			Incidents int `json:"incidents"`
		} `json:"erased"`
	}
	if err := json.Unmarshal(eraseRec.Body.Bytes(), &eraseBody); err != nil {
		t.Fatalf("decode erase response: %v", err)
	}
	if eraseBody.Erased.Events != 1 || eraseBody.Erased.Incidents != 1 {
		t.Errorf("erased = %+v, want 1 event and 1 incident", eraseBody.Erased)
	}

	exportRec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	if exportRec.Code != http.StatusOK {
		t.Fatalf("export after erase: status = %d, body %s", exportRec.Code, exportRec.Body)
	}
	var exportBody struct {
		Events    []json.RawMessage `json:"events"`
		Incidents []json.RawMessage `json:"incidents"`
	}
	if err := json.Unmarshal(exportRec.Body.Bytes(), &exportBody); err != nil {
		t.Fatalf("decode export response: %v", err)
	}
	if len(exportBody.Events) != 0 || len(exportBody.Incidents) != 0 {
		t.Errorf("export after erase still found %d events, %d incidents -- the identifying "+
			"link was not actually removed", len(exportBody.Events), len(exportBody.Incidents))
	}
}

// TestDSAREraseUnderALegalHoldKeepsTheDataAndSaysWhy: through the endpoint,
// an erasure while a hold is in force erases nothing, the response and the
// person's export say the data was kept because of a legal hold (never the
// hold's reason), and a new request after release erases it.
func TestDSAREraseUnderALegalHoldKeepsTheDataAndSaysWhy(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	identifier := "erase-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)
	if _, err := f.env.DB.SetLegalHold(ctx, f.tenantA.ID, uuid.Nil, "docket 7781"); err != nil {
		t.Fatalf("set hold: %v", err)
	}

	type erasedBody struct {
		Erased struct {
			Events    int `json:"events"`
			Incidents int `json:"incidents"`
			Withheld  *struct {
				Reason    string `json:"reason"`
				Events    int    `json:"events"`
				Incidents int    `json:"incidents"`
				Note      string `json:"note"`
			} `json:"withheld"`
		} `json:"erased"`
	}
	erase := func() erasedBody {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": identifier})
		if rec.Code != http.StatusOK {
			t.Fatalf("erase: status = %d, body %s", rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "docket") {
			t.Errorf("the erase response carries the hold's reason: %s", rec.Body)
		}
		var body erasedBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode erase response: %v", err)
		}
		return body
	}

	held := erase()
	if held.Erased.Events != 0 || held.Erased.Incidents != 0 {
		t.Errorf("erased under a hold = %+v, want nothing", held.Erased)
	}
	if w := held.Erased.Withheld; w == nil || w.Reason != "legal_hold" || w.Events != 1 || w.Incidents != 1 ||
		!strings.Contains(w.Note, "legal hold") {
		t.Errorf("withheld = %+v, want 1 event and 1 incident kept for legal_hold", w)
	}

	exportRec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	if exportRec.Code != http.StatusOK {
		t.Fatalf("export: status = %d, body %s", exportRec.Code, exportRec.Body)
	}
	var export struct {
		Events  []json.RawMessage `json:"events"`
		Summary struct {
			Text string `json:"text"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(exportRec.Body.Bytes(), &export); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(export.Events) != 1 {
		t.Errorf("export under a hold found %d events, want the 1 kept", len(export.Events))
	}
	for _, want := range []string{"nothing was erased", "kept because of the legal hold", "1 policy event(s)",
		"after the hold is released"} {
		if !strings.Contains(export.Summary.Text, want) {
			t.Errorf("export summary does not say %q:\n%s", want, export.Summary.Text)
		}
	}
	if strings.Contains(exportRec.Body.String(), "docket") {
		t.Error("the export carries the hold's reason")
	}

	if _, err := f.env.DB.ReleaseLegalHold(ctx, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	after := erase()
	if after.Erased.Withheld != nil || after.Erased.Events != 1 || after.Erased.Incidents != 1 {
		t.Errorf("erasure after release = %+v, want 1 event and 1 incident erased", after.Erased)
	}
}

func TestDSAREraseIsAudited(t *testing.T) {
	f := newFixture(t)
	identifier := "erase-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	rec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	// The entry names the identifier by its hash, never the address itself:
	// the audit log is permanent, and writing the erased address into it
	// would undo the erasure it records.
	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'dsar.erase' and target_type = 'subject_hash'
		  and target_id = $2 and actor_email = $3`,
		f.tenantA.ID, hex.EncodeToString(store.SubjectHash(f.tenantA.ID, identifier)),
		"admin@alpha.example").Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if count != 1 {
		t.Errorf("dsar.erase appears %d times in the audit log, want 1", count)
	}
	var leaked int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = 'dsar.erase'
		  and (target_id = $2 or detail::text like '%' || $2 || '%')`,
		f.tenantA.ID, identifier).Scan(&leaked); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if leaked != 0 {
		t.Error("the dsar.erase entry carries the erased identifier")
	}
	if _, err := f.env.DB.VerifyAuditChain(context.Background(), f.tenantA.ID); err != nil {
		t.Errorf("the audit chain does not verify after an erasure: %v", err)
	}
}

// TestDSAREraseDoesNotCrossTenants: tenant B erasing "the same" identifier
// must not touch tenant A's rows -- the same RLS boundary the export proves.
func TestDSAREraseDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	identifier := "erase-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	rec := f.postJSON(t, "/api/v1/dsar/erase", "token-b", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	exportRec := f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	var exportBody struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(exportRec.Body.Bytes(), &exportBody); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(exportBody.Events) != 1 {
		t.Errorf("tenant A's event survived tenant B's own erase call: got %d, want 1 untouched",
			len(exportBody.Events))
	}
}
