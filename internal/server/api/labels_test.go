package api_test

import (
	"net/http"
	"testing"
)

// A tenant's own custom label hierarchy -- docs/features/01-detection-classification.md's
// "Still [~]" bullet named this gap explicitly: only the four built-in
// labels were recognised, with nothing letting a tenant define their own.

func TestOnlyAnAdminCanPutALabel(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/labels", "token-a-analyst", map[string]any{
		"name": "SECRET", "rank": 5,
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestPuttingALabelRequiresAuth(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/labels", "", map[string]any{
		"name": "SECRET", "rank": 5,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestPutLabelCreatesAndListsIt(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{
		"name": "SECRET", "rank": 5,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put: status = %d, body %s", rec.Code, rec.Body)
	}
	created := decode(t, rec.Body)
	if created["name"] != "SECRET" {
		t.Errorf("name = %v, want SECRET", created["name"])
	}
	if rank, _ := created["rank"].(float64); rank != 5 {
		t.Errorf("rank = %v, want 5", created["rank"])
	}

	rec = f.do(t, http.MethodGet, "/api/v1/labels", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	labels, ok := body["labels"].([]any)
	if !ok || len(labels) != 1 {
		t.Fatalf("labels = %v, want one entry", body["labels"])
	}
}

// TestPutLabelRejectsABuiltInName: a custom label shadowing PUBLIC,
// INTERNAL, CONFIDENTIAL, or RESTRICTED would make ParseLabelNameIn's
// "custom checked first" order matter in a way nobody configuring it would
// expect.
func TestPutLabelRejectsABuiltInName(t *testing.T) {
	f := newFixture(t)

	for _, name := range []string{"restricted", "Public", "CONFIDENTIAL", "internal"} {
		rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{
			"name": name, "rank": 5,
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("name %q: status = %d, want 400", name, rec.Code)
		}
	}
}

func TestPutLabelRejectsABadName(t *testing.T) {
	f := newFixture(t)

	for _, name := range []string{"", "1SECRET", "has/a/slash", "a"} {
		rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{
			"name": name, "rank": 5,
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("name %q: status = %d, want 400", name, rec.Code)
		}
	}
}

func TestPutLabelRejectsAnOutOfRangeRank(t *testing.T) {
	f := newFixture(t)

	for _, rank := range []int{-1, 1001} {
		rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{
			"name": "SECRET", "rank": rank,
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("rank %d: status = %d, want 400", rank, rec.Code)
		}
	}
}

func TestLabelsDoNotCrossTenants(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{
		"name": "SECRET", "rank": 5,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put: status = %d, body %s", rec.Code, rec.Body)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/labels", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if labels, _ := body["labels"].([]any); len(labels) != 0 {
		t.Errorf("tenant b sees %d labels that belong to tenant a", len(labels))
	}
}

func TestOnlyAnAdminCanDeleteALabel(t *testing.T) {
	f := newFixture(t)
	f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{"name": "SECRET", "rank": 5})

	rec := f.do(t, http.MethodDelete, "/api/v1/labels/SECRET", "token-a-analyst")
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestDeletingALabelRemovesIt(t *testing.T) {
	f := newFixture(t)
	f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{"name": "SECRET", "rank": 5})

	rec := f.do(t, http.MethodDelete, "/api/v1/labels/SECRET", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: status = %d, body %s", rec.Code, rec.Body)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/labels", "token-a")
	body := decode(t, rec.Body)
	if labels, _ := body["labels"].([]any); len(labels) != 0 {
		t.Errorf("label still present after delete: %v", labels)
	}
}

func TestDeletingAnUnknownLabelIs404(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodDelete, "/api/v1/labels/DOES-NOT-EXIST", "token-a")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// TestPutLabelIsAudited mirrors TestQueryDeviceIsAudited: configuring what
// the fleet treats as a custom sensitivity level is exactly the kind of
// action the audit trail exists for.
func TestPutLabelIsAudited(t *testing.T) {
	f := newFixture(t)

	before := f.countAudit(t, "label.put")
	rec := f.postJSON(t, "/api/v1/labels", "token-a", map[string]any{"name": "SECRET", "rank": 5})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "label.put") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "label.put")
	if detail["rank"] != float64(5) {
		t.Errorf("the audit entry does not carry the rank put: %v", detail)
	}
}
