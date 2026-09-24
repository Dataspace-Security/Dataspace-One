package api_test

import (
	"context"
	"net/http"
	"testing"
)

// The risk-score-crossing-a-threshold trigger's own setting -- the second
// trigger, next to SLA breach, for docs/features/05-incident-response-risk.md's
// SOAR-playbooks gap. Not the sweep itself (proven against a real database
// in internal/server/maintenance's own tests); this is the console-facing
// setting it reads.

func TestRiskTicketThresholdDefaultsToNullBeforeAnythingIsSet(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/risk-ticket-threshold", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["threshold"] != nil {
		t.Errorf("threshold = %v, want null (not opted in)", body["threshold"])
	}
}

func TestChangingRiskTicketThresholdRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	change := map[string]any{"threshold": 70}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", tc.token, change)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}

	// Every role can read it, the same reasoning working hours and retention
	// already carry: it explains why an incident got a ticket filed for it.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/risk-ticket-threshold", token); rec.Code != http.StatusOK {
			t.Errorf("%s cannot read the risk ticket threshold: %d", token, rec.Code)
		}
	}
}

func TestRiskTicketThresholdRoundTripsThroughTheAPI(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", "token-a",
		map[string]any{"threshold": 65})
	if rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if int(body["threshold"].(float64)) != 65 {
		t.Errorf("PUT response threshold = %v, want 65", body["threshold"])
	}

	rec = f.do(t, http.MethodGet, "/api/v1/risk-ticket-threshold", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	body = decode(t, rec.Body)
	if int(body["threshold"].(float64)) != 65 {
		t.Errorf("GET after set threshold = %v, want 65", body["threshold"])
	}
}

func TestRiskTicketThresholdCanBeClearedByOptingOut(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", "token-a",
		map[string]any{"threshold": 65}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", "token-a",
		map[string]any{"threshold": nil})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["threshold"] != nil {
		t.Errorf("threshold after clearing = %v, want null", body["threshold"])
	}
}

func TestRiskTicketThresholdIsValidated(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"below zero", map[string]any{"threshold": -1}},
		{"above one hundred", map[string]any{"threshold": 101}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestChangingRiskTicketThresholdIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	before := f.countAudit(t, "risk_ticket_threshold.configure")
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", "token-a",
		map[string]any{"threshold": 80}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "risk_ticket_threshold.configure") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "risk_ticket_threshold.configure")
	if detail["from"] != nil {
		t.Errorf("audit 'from' = %v, want nil (nothing was configured before)", detail["from"])
	}
	if int(detail["to"].(float64)) != 80 {
		t.Errorf("audit 'to' = %v, want 80", detail["to"])
	}

	if _, err := f.env.DB.VerifyAuditChain(ctx, f.tenantA.ID); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

func TestRiskTicketThresholdIsTenantScoped(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/risk-ticket-threshold", "token-a",
		map[string]any{"threshold": 80}); rec.Code != http.StatusOK {
		t.Fatalf("set for A: %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/risk-ticket-threshold", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("read for B: %d", rec.Code)
	}
	body := decode(t, rec.Body)
	if body["threshold"] != nil {
		t.Errorf("tenant B sees threshold %v, which is tenant A's setting", body["threshold"])
	}
}
