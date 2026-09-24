package api_test

import (
	"context"
	"net/http"
	"testing"
)

// What risk.Input.PrivilegedUser is evaluated against -- the third of
// risk.Score's declared-but-unreachable factors, closed the same way
// off_hours was: docs/features/05-incident-response-risk.md. Not the
// scorer itself (proven in internal/server/risk and end-to-end in
// internal/server/ingest); this is the console-facing setting it reads.

func TestPrivilegedUsersDefaultsToEmptyBeforeAnythingIsSet(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/privileged-users", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	identifiers, ok := body["identifiers"].([]any)
	if !ok || len(identifiers) != 0 {
		t.Errorf("identifiers = %v, want an empty list", body["identifiers"])
	}
}

func TestChangingPrivilegedUsersRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	change := map[string]any{"identifiers": []string{"priya@bank.example"}}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", tc.token, change)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}

	// Every role can read it, the same reasoning working hours and the
	// risk ticket threshold already carry: it explains why an event scored
	// the way it did.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/privileged-users", token); rec.Code != http.StatusOK {
			t.Errorf("%s cannot read privileged users: %d", token, rec.Code)
		}
	}
}

func TestPrivilegedUsersRoundTripsThroughTheAPI(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", "token-a",
		map[string]any{"identifiers": []string{"priya@bank.example", "rakesh@bank.example"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	identifiers, _ := body["identifiers"].([]any)
	if len(identifiers) != 2 {
		t.Errorf("PUT response identifiers = %v, want 2 entries", body["identifiers"])
	}

	rec = f.do(t, http.MethodGet, "/api/v1/privileged-users", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	body = decode(t, rec.Body)
	identifiers, _ = body["identifiers"].([]any)
	if len(identifiers) != 2 {
		t.Errorf("GET after set identifiers = %v, want 2 entries", body["identifiers"])
	}
}

func TestPrivilegedUsersCanBeClearedByOptingOut(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", "token-a",
		map[string]any{"identifiers": []string{"priya@bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", "token-a",
		map[string]any{"identifiers": []string{}})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	identifiers, _ := body["identifiers"].([]any)
	if len(identifiers) != 0 {
		t.Errorf("identifiers after clearing = %v, want empty", body["identifiers"])
	}
}

func TestPrivilegedUsersIsValidated(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"blank identifier", map[string]any{"identifiers": []string{"priya@bank.example", "   "}}},
		{"over 500 identifiers", map[string]any{"identifiers": manyIdentifiers(501)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

func manyIdentifiers(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "user" + string(rune('a'+i%26)) + string(rune('0'+i/26%10))
	}
	return out
}

func TestChangingPrivilegedUsersIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	before := f.countAudit(t, "privileged_users.configure")
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", "token-a",
		map[string]any{"identifiers": []string{"priya@bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "privileged_users.configure") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	if _, err := f.env.DB.VerifyAuditChain(ctx, f.tenantA.ID); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

func TestPrivilegedUsersIsTenantScoped(t *testing.T) {
	f := newFixture(t)

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privileged-users", "token-a",
		map[string]any{"identifiers": []string{"priya@bank.example"}}); rec.Code != http.StatusOK {
		t.Fatalf("set for A: %d %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/privileged-users", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("read for B: %d", rec.Code)
	}
	body := decode(t, rec.Body)
	identifiers, _ := body["identifiers"].([]any)
	if len(identifiers) != 0 {
		t.Errorf("tenant B sees identifiers %v, which is tenant A's setting", body["identifiers"])
	}
}
