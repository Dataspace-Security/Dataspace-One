package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestAppControlPublisherAndAllowRules(t *testing.T) {
	f := newOpsFixture(t)
	base := "/api/v1/app-control/rules"
	for _, bad := range []map[string]any{
		{"match": "thumbprint", "value": "abc"},
		{"match": "team_id", "value": "short"},
		{"match": "package", "value": "has space"},
		{"match": "name", "value": "x", "action": "maybe"},
	} {
		if rec := f.send(t, http.MethodPost, base, "token-a-owner", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%v = %d", bad, rec.Code)
		}
	}
	for _, good := range []map[string]any{
		{"match": "publisher", "value": "Contoso*", "action": "allow"},
		{"match": "thumbprint", "value": strings.Repeat("ab", 20)},
		{"match": "team_id", "value": "abcde12345", "action": "allow"},
		{"match": "package", "value": "netcat-*"},
	} {
		if rec := f.send(t, http.MethodPost, base, "token-a-owner", good); rec.Code != http.StatusCreated {
			t.Errorf("%v = %d %s", good, rec.Code, rec.Body)
		}
	}
	rec := f.send(t, http.MethodGet, base, "token-a-owner", nil)
	body := rec.Body.String()
	if !strings.Contains(body, `"action":"allow"`) || !strings.Contains(body, strings.ToUpper(strings.Repeat("ab", 20))) ||
		!strings.Contains(body, "ABCDE12345") {
		t.Fatalf("list = %s", body)
	}
}

func TestAppControlViewsAndAuthorization(t *testing.T) {
	f := newOpsFixture(t)
	ctx := t.Context()
	dev, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: f.tenantA.ID, MachineID: "AC-1", Hostname: "lab-1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sum := strings.Repeat("c", 64)
	rep := protocol.HostReport{
		AdminsKnown: true, Admins: []protocol.LocalAdmin{{Account: `LAB-1\alice`, Group: "Administrators"}},
		Launches: []protocol.LaunchObserved{
			{Kind: protocol.LaunchLearned, Path: `C:\Apps\tool.exe`, SHA256: sum, Publisher: "Contoso Ltd", Count: 3, FirstSeen: now, LastSeen: now},
			{Kind: protocol.LaunchPrivileged, Path: `C:\Windows\System32\cmd.exe`, User: `LAB-1\alice`, Count: 1, FirstSeen: now, LastSeen: now},
		},
		Enforcement: &protocol.AppEnforcementStatus{Method: protocol.EnforceTerminate},
	}
	if _, err := f.env.DB.RecordHostReport(ctx, f.tenantA.ID, dev.ID, rep, now); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/app-control/rules", "token-a-owner",
		map[string]any{"match": "publisher", "value": "Contoso*", "action": "allow"}); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	rec := f.send(t, http.MethodGet, "/api/v1/app-control/learning", "token-a-owner", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"covered":true`) || !strings.Contains(rec.Body.String(), `"devices":1`) {
		t.Fatalf("learning = %d %s", rec.Code, rec.Body)
	}
	rec = f.send(t, http.MethodGet, "/api/v1/app-control/launches?kind=privileged", "token-a-owner", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "cmd.exe") {
		t.Fatalf("launches = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodGet, "/api/v1/app-control/launches?kind=learned", "token-a-owner", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad kind = %d", rec.Code)
	}
	rec = f.send(t, http.MethodGet, "/api/v1/app-control/local-admins", "token-a-owner", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `LAB-1\\alice`) {
		t.Fatalf("local admins = %d %s", rec.Code, rec.Body)
	}
	rec = f.send(t, http.MethodGet, "/api/v1/app-control/status", "token-a-owner", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "terminate_after_launch") {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}

	// Unauthorized software against the catalogue policy.
	if _, _, err := f.env.DB.ReplaceSoftware(ctx, f.tenantA.ID, dev.ID, []store.IncomingSoftware{
		{Name: "AnyDesk", Publisher: "AnyDesk Software"}, {Name: "Notepad++"}, {Name: "7-Zip"}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []store.SoftwarePolicy{{Name: "AnyDesk", Status: "blocked"}, {Name: "7-Zip", Status: "approved"}} {
		if _, _, err := f.env.DB.PutSoftwarePolicy(ctx, f.tenantA.ID, p, false, &f.owner.ID, f.owner.Email); err != nil {
			t.Fatal(err)
		}
	}
	rec = f.send(t, http.MethodGet, "/api/v1/app-control/unauthorized-software", "token-a-owner", nil)
	if b := rec.Body.String(); !strings.Contains(b, "AnyDesk") || strings.Contains(b, "Notepad") || strings.Contains(b, "7-Zip") {
		t.Fatalf("blocked only = %s", b)
	}
	rec = f.send(t, http.MethodGet, "/api/v1/app-control/unauthorized-software?approved_only=true", "token-a-owner", nil)
	if b := rec.Body.String(); !strings.Contains(b, "AnyDesk") || !strings.Contains(b, `"not_approved"`) || strings.Contains(b, "7-Zip") {
		t.Fatalf("approved only = %s", b)
	}

	// Temporary authorization.
	authz := "/api/v1/app-control/authorizations"
	for _, bad := range []map[string]any{
		{"device_id": dev.ID.String(), "sha256": sum, "duration": "1y", "reason": "x"},
		{"device_id": dev.ID.String(), "sha256": sum, "duration": "1h"},
		{"device_id": dev.ID.String(), "duration": "1h", "reason": "x"},
		{"device_id": dev.ID.String(), "sha256": "zz", "duration": "1h", "reason": "x"},
	} {
		if rec := f.send(t, http.MethodPost, authz, "token-a-owner", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%v = %d", bad, rec.Code)
		}
	}
	if rec := f.send(t, http.MethodPost, authz, "token-a-analyst", map[string]any{"device_id": dev.ID.String(), "sha256": sum, "duration": "1h", "reason": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d", rec.Code)
	}
	rec = f.send(t, http.MethodPost, authz, "token-a-owner", map[string]any{"device_id": dev.ID.String(), "sha256": sum, "duration": "1d", "reason": "vendor support call"})
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), protocol.AppAuthorizationID(sum)) {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body)
	}
	if len(f.auditActions(t, f.tenantA.ID, "app_control.authorization.create")) != 1 {
		t.Error("authorization not audited")
	}
	// Tenant B sees nothing of tenant A's.
	rec = f.send(t, http.MethodGet, "/api/v1/app-control/local-admins", "token-b", nil)
	if strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("tenant B saw A's admins: %s", rec.Body)
	}
}
