package api_test

import (
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// A just-in-time request runs through the approval engine as an
// administrative privilege: a workspace that saved a two-stage policy for
// that type gets both stages before anyone is elevated, and the engine row
// says which type it ran under.
func TestJITRunsUnderTheAdministrativePrivilegePolicy(t *testing.T) {
	ff := newFlowFixture(t)
	ff.putPolicy(t, "administrative_privilege", map[string]any{
		"stages": []map[string]any{
			{"name": "Owner", "mode": "any", "approvers": []map[string]any{{"kind": "role", "value": "owner"}}},
			{"name": "Admins", "mode": "any", "approvers": []map[string]any{{"kind": "role", "value": "admin"}}},
		},
	})
	rec := ff.postJSON(t, "/api/v1/jit/requests", "token-a-analyst", map[string]any{
		"kind": "permission", "target": "policy.publish", "minutes": 30, "reason": "publishing the hotfix for INC-42",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["change_approval"].(map[string]any)["id"].(string)

	var typ string
	if err := ff.env.AdminConn(t).QueryRow(t.Context(), `select request_type from approval_flow_requests
		where tenant_id = $1 and source_kind = $2 and source_id = $3`, ff.tenantA.ID, store.FlowSourceChange, id).Scan(&typ); err != nil {
		t.Fatal(err)
	}
	if typ != "administrative_privilege" {
		t.Fatalf("engine request type = %s, want administrative_privilege", typ)
	}

	grants := func() int {
		var n int
		if err := ff.env.AdminConn(t).QueryRow(t.Context(), `select count(*) from jit_grants where tenant_id = $1`, ff.tenantA.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if rec := ff.postJSON(t, changeBackend+"/"+id+"/approve", "token-a-admin2", map[string]any{"note": "too early"}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin at the owner stage = %d, want 403: %s", rec.Code, rec.Body)
	}
	if rec := ff.postJSON(t, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "stage one"}); rec.Code != http.StatusAccepted {
		t.Fatalf("owner = %d, want 202: %s", rec.Code, rec.Body)
	}
	if n := grants(); n != 0 {
		t.Fatalf("%d grants after the first stage, want none", n)
	}
	if rec := ff.postJSON(t, changeBackend+"/"+id+"/approve", "token-a-admin2", map[string]any{"note": "stage two"}); rec.Code != http.StatusOK {
		t.Fatalf("admin2 = %d: %s", rec.Code, rec.Body)
	}
	if n := grants(); n != 1 {
		t.Fatalf("%d grants after both stages, want 1", n)
	}
}
