package api_test

import (
	"context"
	"net/http"
	"testing"
)

// Working hours: what the risk scorer's off-hours factor is evaluated
// against. The field has been declared and weighted since the scorer was
// written; the only thing missing was a way for a tenant to change it away
// from the shipped default (09:00-19:00, Monday to Friday, India time).

func TestWorkingHoursDefaultsAreServedBeforeAnythingIsSet(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/working-hours", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)

	if got := int(body["start_minute"].(float64)); got != 9*60 {
		t.Errorf("start_minute = %d, want %d (09:00)", got, 9*60)
	}
	if got := int(body["end_minute"].(float64)); got != 19*60 {
		t.Errorf("end_minute = %d, want %d (19:00)", got, 19*60)
	}
	if got := int(body["days"].(float64)); got != 0b0011111 {
		t.Errorf("days = %#b, want %#b (Monday-Friday)", got, 0b0011111)
	}
	if got, _ := body["timezone"].(string); got != "Asia/Kolkata" {
		t.Errorf("timezone = %q, want Asia/Kolkata", got)
	}
}

func TestChangingWorkingHoursRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	change := map[string]any{"start_minute": 480}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/working-hours", tc.token, change)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}

	// Every role can read it, the same as retention: it explains a number on
	// a page an analyst or auditor already reads.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/working-hours", token); rec.Code != http.StatusOK {
			t.Errorf("%s cannot read working hours: %d", token, rec.Code)
		}
	}
}

func TestAPartialWorkingHoursBodyIsAPartialChange(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/working-hours", "token-a", map[string]any{
		"start_minute": 8 * 60, "end_minute": 17 * 60, "days": 0b1111111, "timezone": "UTC",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("initial set: %d %s", rec.Code, rec.Body)
	}

	// One field only. The other three must survive untouched.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/working-hours", "token-a",
		map[string]any{"end_minute": 18 * 60})
	if rec.Code != http.StatusOK {
		t.Fatalf("partial set: %d %s", rec.Code, rec.Body)
	}

	body := decode(t, rec.Body)
	if got := int(body["end_minute"].(float64)); got != 18*60 {
		t.Errorf("end_minute = %d, want %d", got, 18*60)
	}
	if got := int(body["start_minute"].(float64)); got != 8*60 {
		t.Errorf("start_minute was reset to %d by a body that did not mention it", got)
	}
	if got := int(body["days"].(float64)); got != 0b1111111 {
		t.Errorf("days was reset to %#b by a body that did not mention it", got)
	}
	if got, _ := body["timezone"].(string); got != "UTC" {
		t.Errorf("timezone was reset to %q by a body that did not mention it", got)
	}
}

func TestWorkingHoursAreValidated(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"end before start", map[string]any{"start_minute": 600, "end_minute": 500}},
		{"end equals start", map[string]any{"start_minute": 600, "end_minute": 600}},
		{"start negative", map[string]any{"start_minute": -1}},
		{"end past midnight", map[string]any{"end_minute": 1441}},
		{"days out of range", map[string]any{"days": 128}},
		{"days negative", map[string]any{"days": -1}},
		// Was accepted: an empty week scores every event as off-hours.
		{"no working day at all", map[string]any{"days": 0}},
		{"unknown timezone", map[string]any{"timezone": "Nowhere/Nowhere"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPut, "/api/v1/working-hours", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestChangingWorkingHoursIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	before := f.countAudit(t, "working_hours.configure")
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/working-hours", "token-a",
		map[string]any{"start_minute": 480}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "working_hours.configure") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "working_hours.configure")
	from, ok := detail["start_minute"].(map[string]any)
	if !ok {
		t.Fatalf("the audit entry does not record the change: %v", detail)
	}
	if int(from["from"].(float64)) != 9*60 || int(from["to"].(float64)) != 480 {
		t.Errorf("audit recorded %v, want a move from %d to 480", from, 9*60)
	}

	if _, err := f.env.DB.VerifyAuditChain(ctx, f.tenantA.ID); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

func TestWorkingHoursAreTenantScoped(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/working-hours", "token-a",
		map[string]any{"start_minute": 480}); rec.Code != http.StatusOK {
		t.Fatalf("set for A: %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/working-hours", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("read for B: %d", rec.Code)
	}
	body := decode(t, rec.Body)
	if got := int(body["start_minute"].(float64)); got != 9*60 {
		t.Errorf("tenant B sees start_minute %d, which is tenant A's setting", got)
	}
}
