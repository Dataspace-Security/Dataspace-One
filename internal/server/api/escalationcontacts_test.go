package api_test

import (
	"context"
	"net/http"
	"testing"
)

// The console-facing setting for the SOAR-playbooks gap's "auto-notify
// beyond the assignee" slice -- docs/features/05-incident-response-risk.md's
// own comment named this as unbuilt. Not the sweep itself (proven in
// internal/server/maintenance); this is the setting it reads.

func TestEscalationContactsDefaultsToEmptyBeforeAnythingIsSet(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/escalation-contacts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	emails, ok := body["emails"].([]any)
	if !ok || len(emails) != 0 {
		t.Errorf("emails = %v, want an empty list", body["emails"])
	}
}

func TestChangingEscalationContactsRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	change := map[string]any{"emails": []string{"oncall@bank.example"}}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", tc.token, change)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}

	// Every role can read it, the same reasoning privileged-users and the
	// risk ticket threshold already carry: it explains who would be
	// notified, not just who can change it.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/escalation-contacts", token); rec.Code != http.StatusOK {
			t.Errorf("%s cannot read escalation contacts: %d", token, rec.Code)
		}
	}
}

func TestEscalationContactsRoundTripsThroughTheAPI(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", "token-a",
		map[string]any{"emails": []string{"oncall@bank.example", "manager@bank.example"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	emails, _ := body["emails"].([]any)
	if len(emails) != 2 {
		t.Errorf("PUT response emails = %v, want 2 entries", body["emails"])
	}

	rec = f.do(t, http.MethodGet, "/api/v1/escalation-contacts", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	body = decode(t, rec.Body)
	emails, _ = body["emails"].([]any)
	if len(emails) != 2 {
		t.Errorf("GET after set emails = %v, want 2 entries", body["emails"])
	}
}

func TestEscalationContactsCanBeClearedByOptingOut(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", "token-a",
		map[string]any{"emails": []string{"oncall@bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", "token-a",
		map[string]any{"emails": []string{}})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	emails, _ := body["emails"].([]any)
	if len(emails) != 0 {
		t.Errorf("emails after clearing = %v, want empty", body["emails"])
	}
}

func TestEscalationContactsIsValidated(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"malformed address", map[string]any{"emails": []string{"oncall@bank.example", "not-an-email"}}},
		{"over 50 contacts", map[string]any{"emails": manyEscalationContacts(51)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

func manyEscalationContacts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "user" + string(rune('a'+i%26)) + string(rune('0'+i/26%10)) + "@bank.example"
	}
	return out
}

func TestChangingEscalationContactsIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	before := f.countAudit(t, "escalation_contacts.configure")
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", "token-a",
		map[string]any{"emails": []string{"oncall@bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "escalation_contacts.configure") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	if _, err := f.env.DB.VerifyAuditChain(ctx, f.tenantA.ID); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

func TestEscalationContactsIsTenantScoped(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/escalation-contacts", "token-a",
		map[string]any{"emails": []string{"oncall@bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("set for A: %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/escalation-contacts", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("read for B: %d", rec.Code)
	}
	body := decode(t, rec.Body)
	emails, _ := body["emails"].([]any)
	if len(emails) != 0 {
		t.Errorf("tenant B sees emails %v, which is tenant A's setting", body["emails"])
	}
}
