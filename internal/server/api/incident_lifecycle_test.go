package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

// The incident lifecycle (PRD 51) through the console's endpoints.

type historyBody struct {
	Status      string   `json:"status"`
	ReopenCount int      `json:"reopen_count"`
	Allowed     []string `json:"allowed"`
	History     []struct {
		FromStatus string `json:"from_status"`
		ToStatus   string `json:"to_status"`
		Actor      string `json:"actor"`
		Reason     string `json:"reason"`
		Reopened   bool   `json:"reopened"`
	} `json:"history"`
}

func statusHistory(t *testing.T, f *fixture, incident, token string) historyBody {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+incident+"/status-history", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("history = %d %s", rec.Code, rec.Body)
	}
	var h historyBody
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestIncidentLifecycleThroughTheAPI(t *testing.T) {
	f := newFixture(t)
	id, _ := seedIncident(t, f, f.tenantA, nil)
	inc := id.String()
	status := func(body map[string]any) *httpResult {
		rec := f.postJSON(t, "/api/v1/incidents/"+inc+"/status", "token-a", body)
		return &httpResult{code: rec.Code, body: rec.Body.String()}
	}

	if h := statusHistory(t, f, inc, "token-a"); h.Status != "new" || !slices.Contains(h.Allowed, "triaged") || slices.Contains(h.Allowed, "closed") {
		t.Fatalf("a new incident offers %v", h.Allowed)
	}
	if r := status(map[string]any{"status": "triaged", "reason": "looks real", "expected_status": "new"}); r.code != http.StatusOK {
		t.Fatalf("triage = %d %s", r.code, r.body)
	}
	if r := status(map[string]any{"status": "escalated"}); r.code != http.StatusOK {
		t.Fatalf("escalate = %d %s", r.code, r.body)
	}
	// Closing before resolving: 409 with the allowed moves.
	r := status(map[string]any{"status": "closed"})
	if r.code != http.StatusConflict {
		t.Fatalf("close an open incident = %d %s, want 409", r.code, r.body)
	}
	var refusal map[string]any
	_ = json.Unmarshal([]byte(r.body), &refusal)
	if refusal["code"] != "invalid_transition" || refusal["current_status"] != "escalated" {
		t.Fatalf("refusal = %v", refusal)
	}
	// Unknown statuses are still a 400, and resolving still needs /resolve.
	if r := status(map[string]any{"status": "resolved"}); r.code != http.StatusBadRequest {
		t.Fatalf("resolve through /status = %d", r.code)
	}
	if r := status(map[string]any{"status": "assigned"}); r.code != http.StatusBadRequest {
		t.Fatalf("assigned as a status = %d (it is a field)", r.code)
	}

	// A false-positive resolve keeps its tuning note through the close.
	if rec := f.postJSON(t, "/api/v1/incidents/"+inc+"/resolve", "token-a", map[string]any{
		"resolution": "false_positive", "fp_detector": "aadhaar", "fp_cause": "detector", "reason": "test file",
	}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body)
	}
	if r := status(map[string]any{"status": "closed", "expected_status": "resolved"}); r.code != http.StatusOK {
		t.Fatalf("close = %d %s", r.code, r.body)
	}
	got := incidentByID(t, f, f.tenantA, id)
	if got.Status != "closed" || got.Resolution == nil || *got.Resolution != "false_positive" ||
		got.FPDetector != "aadhaar" || got.FPCause != "detector" {
		t.Fatalf("closed incident lost its verdict or tuning note: %+v", got)
	}
	// A closed verdict cannot be resolved again in place.
	if rec := f.postJSON(t, "/api/v1/incidents/"+inc+"/resolve", "token-a",
		map[string]any{"resolution": "true_positive"}); rec.Code != http.StatusConflict {
		t.Fatalf("re-resolve a closed incident = %d %s, want 409", rec.Code, rec.Body)
	}

	// Reopen returns it to investigating, counted.
	if r := status(map[string]any{"status": "investigating", "reason": "it happened again"}); r.code != http.StatusOK {
		t.Fatalf("reopen = %d %s", r.code, r.body)
	}
	h := statusHistory(t, f, inc, "token-a-auditor")
	if h.Status != "investigating" || h.ReopenCount != 1 {
		t.Fatalf("after reopen: %+v", h)
	}
	var moves []string
	for _, c := range h.History {
		moves = append(moves, c.FromStatus+">"+c.ToStatus)
	}
	want := []string{"new>triaged", "triaged>escalated", "escalated>resolved", "resolved>closed", "closed>investigating"}
	if !slices.Equal(moves, want) {
		t.Fatalf("history = %v, want %v", moves, want)
	}
	if h.History[0].Reason != "looks real" || h.History[0].Actor != "admin@alpha.example" || !h.History[4].Reopened {
		t.Fatalf("history rows: %+v", h.History)
	}
	if got := incidentByID(t, f, f.tenantA, id); got.ReopenCount != 1 {
		t.Fatalf("the incident list does not carry the reopen count: %+v", got)
	}

	// The status filter knows the new statuses.
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents?status=closed", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("filter closed = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents?status=bogus", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("filter bogus = %d", rec.Code)
	}
}

// An auditor reads the history and changes nothing.
func TestAuditorsCannotMoveTheLifecycle(t *testing.T) {
	f := newFixture(t)
	id, _ := seedIncident(t, f, f.tenantA, nil)
	if rec := f.postJSON(t, "/api/v1/incidents/"+id.String()+"/status", "token-a-auditor",
		map[string]any{"status": "triaged"}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor triage = %d, want 403", rec.Code)
	}
	// Another tenant's incident is not found.
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+id.String()+"/status-history", "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant history = %d, want 404", rec.Code)
	}
}

type httpResult struct {
	code int
	body string
}
