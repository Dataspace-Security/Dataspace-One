package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// An approved portal request carries out what was asked (0630): USB access
// becomes a time-boxed exception grant on the named device for the
// device-control rules that restrict it, in the device's exceptions
// document; a request the server cannot act on says so instead of
// pretending; each is audited as executed-because-approved, once.
func TestApprovedPortalRequestsAreCarriedOut(t *testing.T) {
	f := newSelfServiceFixture(t)
	ctx := context.Background()
	device := f.deviceOf(t, f.tenantA)
	code, rule := f.createDeviceRule(t, "token-a", "block removable storage", map[string]any{
		"match": map[string]any{"kind": "any_removable"}, "action": "block",
	})
	if code != http.StatusCreated {
		t.Fatalf("create rule = %d %v", code, rule)
	}

	file := func(body map[string]any) string {
		t.Helper()
		rec := f.send(t, http.MethodPost, "/api/v1/me/service-requests", "token-emp", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("file = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["id"].(string)
	}
	approve := func(id string) map[string]any {
		t.Helper()
		rec := f.send(t, http.MethodPost, "/api/v1/service-requests/"+id+"/decide", "token-a-analyst", map[string]any{"approve": true})
		if rec.Code != http.StatusOK {
			t.Fatalf("approve = %d %s", rec.Code, rec.Body)
		}
		body := decode(t, rec.Body)
		if body["status"] != "approved" {
			t.Fatalf("decision = %v", body)
		}
		exec, _ := body["execution"].(map[string]any)
		if exec == nil {
			t.Fatalf("no execution in %v", body)
		}
		return exec
	}

	usb := file(map[string]any{"kind": "usb_access", "subject": "SanDisk 64 GB",
		"justification": "copying audit evidence for the inspection", "duration": "7d", "device_id": device.ID.String()})
	exec := approve(usb)
	if exec["status"] != "done" || exec["target_type"] != "exception_grant" || len(exec["target_ids"].([]any)) != 1 {
		t.Fatalf("usb execution = %v", exec)
	}
	exp, _ := time.Parse(time.RFC3339Nano, exec["expires_at"].(string))
	if d := time.Until(exp); d < 6*24*time.Hour || d > 8*24*time.Hour {
		t.Errorf("a 7-day ask should be a one-week grant, expires in %v", d)
	}
	doc, err := f.env.DB.ExceptionDocumentFor(ctx, f.tenantA.ID, device.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Grants) != 1 || doc.Grants[0].Source != store.ExceptionSourceApproval || doc.Grants[0].PolicyID.String() != rule["ID"] {
		t.Fatalf("device document grants = %+v", doc.Grants)
	}
	// Reversible as every grant is: an administrator can end it early.
	if _, err := f.env.DB.RevokeExceptionGrant(ctx, f.tenantA.ID, doc.Grants[0].ID, uuid.Nil, "done"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	// The queue shows what each approval did.
	queue := decode(t, f.do(t, http.MethodGet, "/api/v1/service-requests", "token-a-analyst").Body)
	row := queue["requests"].([]any)[0].(map[string]any)
	if e, _ := row["execution"].(map[string]any); e == nil || e["status"] != "done" {
		t.Fatalf("queue row = %v", row)
	}
	// The requester is told it is in place, and until when.
	var body string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `select body from notifications
		where tenant_id = $1 and user_id = $2 and kind = 'service_request.decided'`, f.tenantA.ID, f.empID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "in place until") {
		t.Errorf("requester notice = %q", body)
	}

	// No device named: approved, recorded as skipped, nothing granted.
	dlp := file(map[string]any{"kind": "dlp_exception", "subject": "upload rule",
		"justification": "sending the signed contract to the client"})
	if e := approve(dlp); e["status"] != "skipped" || !strings.Contains(e["message"].(string), "no device") {
		t.Fatalf("dlp without a device = %v", e)
	}
	// Software that the catalogue does not have: skipped, and says why.
	sw := file(map[string]any{"kind": "software", "subject": "Some Unpublished Tool",
		"justification": "needed for the quarterly close", "device_id": device.ID.String()})
	if e := approve(sw); e["status"] == "done" || e["message"] == "" {
		t.Fatalf("unknown software = %v", e)
	}

	if n := len(f.auditActions(t, f.tenantA.ID, "approval.executed")); n != 3 {
		t.Errorf("approval.executed audited %d times, want 3", n)
	}
}

// Carrying out is idempotent: a second claim of the same approved request
// does nothing, and a failed one may be retried.
func TestApprovalExecutionIsClaimedOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id := uuid.New()
	_, claimed, err := f.env.DB.ClaimApprovalExecution(ctx, f.tenantA.ID, store.ExecSourceApprovalFlow, id, "usb_access", nil)
	if err != nil || !claimed {
		t.Fatalf("first claim = %v %v", claimed, err)
	}
	if _, claimed, _ := f.env.DB.ClaimApprovalExecution(ctx, f.tenantA.ID, store.ExecSourceApprovalFlow, id, "usb_access", nil); claimed {
		t.Fatal("a running execution was claimed twice")
	}
	if _, err := f.env.DB.FinishApprovalExecution(ctx, f.tenantA.ID, store.ExecSourceApprovalFlow, id, store.ExecFailed, "", nil, "provider down", nil); err != nil {
		t.Fatal(err)
	}
	e, claimed, _ := f.env.DB.ClaimApprovalExecution(ctx, f.tenantA.ID, store.ExecSourceApprovalFlow, id, "usb_access", nil)
	if !claimed || e.Attempts != 2 {
		t.Fatalf("retry after failure = %v attempts %d", claimed, e.Attempts)
	}
	_, _ = f.env.DB.FinishApprovalExecution(ctx, f.tenantA.ID, store.ExecSourceApprovalFlow, id, store.ExecDone, "x", []string{"g"}, "", nil)
	if _, claimed, _ := f.env.DB.ClaimApprovalExecution(ctx, f.tenantA.ID, store.ExecSourceApprovalFlow, id, "usb_access", nil); claimed {
		t.Fatal("a done execution was claimed again")
	}
	if _, err := f.env.DB.GetApprovalExecution(ctx, f.tenantB.ID, store.ExecSourceApprovalFlow, id); err == nil {
		t.Fatal("tenant B reads tenant A's execution")
	}
}

// The approval engine's native request types act when approved: an
// administrative privilege becomes a just-in-time grant for the requester,
// USB access an exception grant, and a patch request that references a
// deployment the server cannot approve says so.
func TestApprovedEngineRequestsAreCarriedOut(t *testing.T) {
	ff := newFlowFixture(t)
	ctx := context.Background()
	device := ff.deviceOf(t, ff.tenantA)
	policyID := ff.policyWith(t, "uploads to personal drives", "block")

	submit := func(typ string, detail map[string]any) string {
		t.Helper()
		rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests", "token-a-analyst", map[string]any{
			"request_type": typ, "title": "please", "reason": "needed for the quarter-end close", "detail": detail,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("submit %s = %d %s", typ, rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["id"].(string)
	}
	decide := func(id string) map[string]any {
		t.Helper()
		rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a", map[string]any{"approve": true, "note": "ok"})
		if rec.Code != http.StatusOK {
			t.Fatalf("decide = %d %s", rec.Code, rec.Body)
		}
		e, _ := decode(t, rec.Body)["execution"].(map[string]any)
		if e == nil {
			t.Fatalf("no execution for %s", id)
		}
		return e
	}

	jit := submit("administrative_privilege", map[string]any{"kind": "permission", "target": "policy.publish", "minutes": 30})
	if e := decide(jit); e["status"] != "done" || e["target_type"] != "jit_grant" {
		t.Fatalf("admin privilege execution = %v", e)
	}
	var analyst uuid.UUID
	if err := ff.env.AdminConn(t).QueryRow(t.Context(), `select id from users where tenant_id = $1 and email = 'analyst@alpha.example'`,
		ff.tenantA.ID).Scan(&analyst); err != nil {
		t.Fatal(err)
	}
	grants, err := ff.env.DB.ActiveJITGrants(ctx, ff.tenantA.ID, analyst, time.Now())
	if err != nil || len(grants) != 1 || grants[0].Target != "policy.publish" {
		t.Fatalf("analyst's live grants = %+v %v", grants, err)
	}

	usb := submit("usb_access", map[string]any{"device_id": device.ID.String(), "policy_id": policyID, "duration": "1d"})
	if e := decide(usb); e["status"] != "done" || e["target_type"] != "exception_grant" {
		t.Fatalf("usb execution = %v", e)
	}

	patch := submit("patch", map[string]any{"deployment_id": "d-does-not-exist"})
	if e := decide(patch); e["status"] != "failed" || e["message"] == "" {
		t.Fatalf("patch execution = %v", e)
	}
	cfg := submit("configuration_change", nil)
	if e := decide(cfg); e["status"] != "skipped" {
		t.Fatalf("configuration change without a reference = %v", e)
	}

	var n int
	if err := ff.env.AdminConn(t).QueryRow(t.Context(), `select count(*) from approval_executions where tenant_id = $1`, ff.tenantA.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Errorf("executions = %d, want 4", n)
	}
}
