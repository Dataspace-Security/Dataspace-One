package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// fixtureWithCompliance stands up a second server instance against the same
// store and sealer as an ordinary fixture -- the default fixture leaves
// opts.Compliance nil, which is enough for every other endpoint's tests but
// makes both the status and export handlers 503 immediately, before the
// property this file actually wants to test (a real PDF, or a real CSV) is
// ever reached. Same pattern TestCreateTicketFailsClosedWithNoSealerConfigured
// already uses for a second server sharing one store.
func fixtureWithCompliance(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)

	userA, err := f.env.DB.UserByEmail(context.Background(), f.tenantA.ID, "admin@alpha.example")
	if err != nil {
		t.Fatalf("look up admin user: %v", err)
	}

	withCompliance := *f
	withCompliance.server = api.New(f.env.DB, api.Options{
		Auth: stubVerifier{"token-a": {
			UserID: userA.ID, TenantID: f.tenantA.ID, Email: userA.Email, Role: "admin",
		}},
		Sealer: f.sealer,
		Compliance: compliance.New(
			compliance.NewRegistry(compliance.StoreProbes(f.env.DB, time.Now, f.sealer,
				func() int { return 1 })...), nil),
		DevTokenEnabled: true,
		AgentURL:        testAgentURL,
		Log:             slog.New(slog.DiscardHandler),
	})
	return &withCompliance
}

// GET /api/v1/compliance/snapshots/{date} -- the historical detail behind
// the console's "Recorded history" drill-in. Seeded directly at the store
// layer (store.PutComplianceSnapshot) rather than through the scheduled
// snapshotter, which this fixture does not wire up; the property under test
// is the handler's own date matching and response shape, not the evaluation
// pipeline that produced the document in production.

func (f *fixture) putSnapshot(t *testing.T, on time.Time, document string) {
	t.Helper()
	_, err := f.env.DB.PutComplianceSnapshot(context.Background(), store.ComplianceSnapshot{
		TenantID: f.tenantA.ID, TakenOn: on,
		Document: json.RawMessage(document),
		Total:    10, Satisfied: 7, Gaps: 2, Manual: 1, Unknown: 0,
	})
	if err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
}

func TestComplianceSnapshotReturnsTheStoredDocumentForThatDate(t *testing.T) {
	f := newFixture(t)
	on := time.Date(2026, 3, 12, 0, 0, 0, 0, time.UTC)
	f.putSnapshot(t, on, `{"frameworks":[{"id":"iso27001","name":"ISO 27001"}],"evaluated_at":"2026-03-12T00:00:00Z"}`)

	rec := f.do(t, http.MethodGet, "/api/v1/compliance/snapshots/2026-03-12", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["controls_satisfied"].(float64) != 7 || body["controls_total"].(float64) != 10 {
		t.Errorf("counts = %v, want satisfied=7 total=10", body)
	}
	doc, ok := body["document"].(map[string]any)
	if !ok {
		t.Fatalf("no document object in %v", body)
	}
	frameworks, _ := doc["frameworks"].([]any)
	if len(frameworks) != 1 {
		t.Fatalf("document.frameworks = %v, want 1 entry", frameworks)
	}
}

func TestComplianceSnapshotOnADateWithNoRecordIs404(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/compliance/snapshots/2020-01-01", "token-a")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestComplianceSnapshotRejectsAMalformedDate(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/compliance/snapshots/not-a-date", "token-a")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// TestComplianceSnapshotMatchesTheDateExactly: an auditor asking for the
// 12th must not silently receive the 4th's record.
func TestComplianceSnapshotMatchesTheDateExactly(t *testing.T) {
	f := newFixture(t)
	f.putSnapshot(t, time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC), `{"frameworks":[]}`)

	rec := f.do(t, http.MethodGet, "/api/v1/compliance/snapshots/2026-03-12", "token-a")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 -- a snapshot on the 4th must not answer for the 12th", rec.Code)
	}
}

func TestComplianceSnapshotDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	on := time.Date(2026, 3, 12, 0, 0, 0, 0, time.UTC)
	f.putSnapshot(t, on, `{"frameworks":[]}`)

	rec := f.do(t, http.MethodGet, "/api/v1/compliance/snapshots/2026-03-12", "token-b")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 -- tenant B must not read tenant A's snapshot", rec.Code)
	}
}

func TestComplianceSnapshotRequiresCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/compliance/snapshots/2026-03-12", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// --- PDF export -------------------------------------------------------

// TestComplianceExportPDFReturnsARealDocument proves the whole path end to
// end: a real tenant evaluated against real probes, through the real
// handler, producing bytes a reader can actually open -- not just that
// compliance.PDF itself is well-formed in isolation, which
// TestPDFIsAWellFormedDocument in the compliance package already covers.
func TestComplianceExportPDFReturnsARealDocument(t *testing.T) {
	f := fixtureWithCompliance(t)

	rec := f.do(t, http.MethodGet, "/api/v1/compliance/export.pdf", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pdf" {
		t.Errorf("Content-Type = %q, want application/pdf", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") ||
		!strings.Contains(cd, ".pdf") {
		t.Errorf("Content-Disposition = %q, want an attachment filename ending .pdf", cd)
	}
	if !bytes.HasPrefix(rec.Body.Bytes(), []byte("%PDF-1.4")) {
		t.Fatalf("body does not start with a PDF header: %q", rec.Body.Bytes()[:min(40, rec.Body.Len())])
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("%%EOF")) {
		t.Error("body has no end-of-file trailer -- looks truncated")
	}
	// The tenant's own name, looked up by handleComplianceExportPDF from the
	// authenticated request's tenant id, must reach the document -- proving
	// the GetTenant lookup and the PDF writer are actually wired together,
	// not just each independently tested.
	if !bytes.Contains(rec.Body.Bytes(), []byte("alpha-bank")) {
		t.Error("the tenant's own name is missing from the report")
	}
}

// TestComplianceExportPDFRequiresCredentials -- same boundary every other
// compliance endpoint in this file already enforces.
func TestComplianceExportPDFRequiresCredentials(t *testing.T) {
	f := fixtureWithCompliance(t)
	rec := f.do(t, http.MethodGet, "/api/v1/compliance/export.pdf", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// TestComplianceExportPDFIsUnavailableWithoutComplianceConfigured -- the
// ordinary fixture (no Compliance wired) is what every other endpoint in
// this codebase already treats as "not configured"; this endpoint must fail
// the same way rather than panicking on a nil s.compliance.
func TestComplianceExportPDFIsUnavailableWithoutComplianceConfigured(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/compliance/export.pdf", "token-a")
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}
