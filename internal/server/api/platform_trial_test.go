package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// An operator extends an ended trial: the workspace is on a trial again,
// ending the given days from now, and writable; the act is audited under the
// operator. A paying workspace is refused, and so are bad requests and
// anyone without platform credentials.
func TestOperatorExtendsAnEndedTrial(t *testing.T) {
	f := operatorFixture(t)
	ctx := context.Background()
	ended := time.Now().Add(-7 * 24 * time.Hour)
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "trial", &ended); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.AdminConn(t).Exec(ctx, `update tenants set read_only_since = now() where id = $1`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	cookie := f.operatorSignIn(t, operatorEmail)
	path := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/trial"

	for _, body := range []map[string]any{
		{"days": 0, "reason": "x"}, {"days": 91, "reason": "x"}, {"days": 14, "reason": " "},
	} {
		if rec := f.operatorReq(t, http.MethodPost, path, body, cookie, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", body, rec.Code)
		}
	}
	if rec := f.operatorReq(t, http.MethodPost, path, map[string]any{"days": 14, "reason": "evaluating"}, nil, nil); rec.Code == http.StatusOK {
		t.Fatal("extended without platform credentials")
	}

	rec := f.operatorReq(t, http.MethodPost, path, map[string]any{"days": 14, "reason": "customer asked for two more weeks"}, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("extend: %d %s", rec.Code, rec.Body)
	}
	a, err := f.env.DB.TenantAccount(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Plan != "trial" || a.TrialEndsAt == nil || a.ReadOnlySince != nil {
		t.Fatalf("account %+v", a)
	}
	if d := time.Until(*a.TrialEndsAt); d < 13*24*time.Hour || d > 15*24*time.Hour {
		t.Fatalf("trial ends in %s, want about 14 days from now", d)
	}
	// Extending again adds to the current end, not to today.
	first := *a.TrialEndsAt
	f.operatorReq(t, http.MethodPost, path, map[string]any{"days": 7, "reason": "one more week"}, cookie, nil)
	a, _ = f.env.DB.TenantAccount(ctx, f.tenantA.ID)
	if got := a.TrialEndsAt.Sub(first); got < 7*24*time.Hour-time.Minute || got > 7*24*time.Hour+time.Minute {
		t.Fatalf("second extension added %s", got)
	}
	if got := f.platformAuditActors(t, "platform.trial.extended"); len(got) != 2 || got[0] != operatorEmail {
		t.Fatalf("audit actors %v", got)
	}

	// A paying workspace is not put back on a trial.
	if err := f.env.DB.SetTenantPlan(ctx, f.tenantB.ID, "team", nil); err != nil {
		t.Fatal(err)
	}
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/tenants/"+f.tenantB.Slug+"/trial", map[string]any{"days": 14, "reason": "x"}, cookie, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("paid workspace: %d", rec.Code)
	}
	rec = f.operatorReq(t, http.MethodPost, "/api/v1/platform/tenants/no-such/trial", map[string]any{"days": 14, "reason": "x"}, cookie, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown workspace: %d", rec.Code)
	}
}

// A trial with no end date has nothing to extend (giving it one would end
// it); a cancelled workspace goes back on a trial from today, and the plan
// history records the change.
func TestOperatorTrialExtensionEdges(t *testing.T) {
	f := operatorFixture(t)
	ctx := context.Background()
	cookie := f.operatorSignIn(t, operatorEmail)
	path := "/api/v1/platform/tenants/" + f.tenantA.Slug + "/trial"

	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "trial", nil); err != nil {
		t.Fatal(err)
	}
	if rec := f.operatorReq(t, http.MethodPost, path, map[string]any{"days": 14, "reason": "asked"}, cookie, nil); rec.Code != http.StatusConflict {
		t.Fatalf("open-ended trial: %d %s", rec.Code, rec.Body)
	}

	if err := f.env.DB.SetTenantPlan(ctx, f.tenantA.ID, "cancelled", nil); err != nil {
		t.Fatal(err)
	}
	rec := f.operatorReq(t, http.MethodPost, path, map[string]any{"days": 7, "reason": "win-back offer"}, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancelled: %d %s", rec.Code, rec.Body)
	}
	a, err := f.env.DB.TenantAccount(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Plan != "trial" || a.TrialEndsAt == nil || a.TrialEndsAt.Sub(time.Now()) < 6*24*time.Hour {
		t.Fatalf("after: plan %s ends %v", a.Plan, a.TrialEndsAt)
	}
	var n int
	if err := f.env.AdminConn(t).QueryRow(ctx,
		`select count(*) from plan_changes where tenant_id = $1 and from_plan = 'cancelled' and to_plan = 'trial'`, f.tenantA.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("plan history has %d cancelled-to-trial rows", n)
	}
}
