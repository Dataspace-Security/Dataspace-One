package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestAIHostTierEditsAndImportsUseIntegrationApproval(t *testing.T) {
	f := newAuthzFixture(t).fixture
	setChangeMode(t, f, store.ChangeActionIntegrationChange, store.ChangeModeTwoPerson)
	const path = "/api/v1/ai-host-tiers"
	check := func(want int) {
		t.Helper()
		rec := f.do(t, http.MethodGet, path, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("read tiers = %d: %s", rec.Code, rec.Body)
		}
		if hosts, ok := decode(t, rec.Body)["hosts"].([]any); !ok || len(hosts) != want {
			t.Fatalf("tier count = %d, want %d", len(hosts), want)
		}
	}
	rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{
		"hosts": []map[string]string{{"host": "ai.example", "tier": "enterprise"}},
	})
	id := approvalID(t, rec, rec.Body.Bytes())
	check(0)
	approve(t, f, id, "token-a-owner")
	check(1)

	// No network is needed: the invalid URL must only reach the replayed
	// import handler after approval, where validation can refuse it.
	const credential = "another-private-token"
	rec = f.sendJSON(t, http.MethodPost, path+"/read", "token-a",
		map[string]string{"base_url": "http://tiers.example", "token": credential})
	id = approvalID(t, rec, rec.Body.Bytes())
	pending := f.do(t, http.MethodGet, changeBackend+"?status=pending", "token-a")
	if strings.Contains(pending.Body.String(), credential) {
		t.Fatal("import credential leaked to the approvals queue")
	}
	rec = f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "https") {
		t.Fatalf("approve import = %d: %s; want validation error from the replayed handler", rec.Code, rec.Body)
	}
	check(1)
}
