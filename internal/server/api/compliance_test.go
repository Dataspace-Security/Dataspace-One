package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
)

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
