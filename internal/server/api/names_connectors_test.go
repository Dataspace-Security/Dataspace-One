package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestNamesConnectorChangesApplyOnlyAfterApproval(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	setChangeMode(t, f, store.ChangeActionIntegrationChange, store.ChangeModeTwoPerson)
	for _, path := range []string{"/api/v1/vectors", "/api/v1/saas"} {
		t.Run(path, func(t *testing.T) {
			connected := func(want bool) {
				t.Helper()
				rec := f.do(t, http.MethodGet, path, "token-a")
				if rec.Code != http.StatusOK || decode(t, rec.Body)["connected"] != want {
					t.Fatalf("get %s: status=%d; want connected=%v", path, rec.Code, want)
				}
			}
			const readToken = "private-connector-token"
			rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]string{
				"base_url": "https://names.example", "token": readToken,
			})
			if rec.Code != http.StatusAccepted {
				t.Fatalf("connect = %d: %s", rec.Code, rec.Body)
			}
			id := approvalID(t, rec, rec.Body.Bytes())
			pending := f.do(t, http.MethodGet, changeBackend+"?status=pending", "token-a")
			if strings.Contains(pending.Body.String(), readToken) {
				t.Fatal("connector token appeared in the approvals queue")
			}
			connected(false)
			approve(t, f, id, "token-a-owner")
			connected(true)

			rec = f.do(t, http.MethodDelete, path, "token-a")
			if rec.Code != http.StatusAccepted {
				t.Fatalf("disconnect = %d: %s", rec.Code, rec.Body)
			}
			id = approvalID(t, rec, rec.Body.Bytes())
			connected(true)
			approve(t, f, id, "token-a-owner")
			connected(false)
		})
	}
}
