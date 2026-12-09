package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/approvalflow"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The approval workflow engine (PRD 17) through the HTTP surface. Principals:
// token-a (admin), token-a-owner, token-a-admin2 (a second admin, so a
// change can have a second stage of admins), token-a-approver (analyst, in
// the Finance department) and token-a-analyst.

type flowFixture struct {
	*authzFixture
}

func newFlowFixture(t *testing.T) *flowFixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	az := &authzFixture{fixture: f, ids: map[string]uuid.UUID{}}
	for _, u := range []struct{ name, email, role string }{
		{"owner", "owner@alpha.example", "owner"},
		{"admin2", "admin2@alpha.example", "admin"},
		{"approver", "approver@alpha.example", "analyst"},
	} {
		created, err := f.env.DB.CreateUser(context.Background(), store.User{
			TenantID: f.tenantA.ID, Email: u.email, Role: u.role,
		})
		if err != nil {
			t.Fatalf("create %s: %v", u.name, err)
		}
		az.ids[u.name] = created.ID
		verifier["token-a-"+u.name] = tenancy.Principal{
			UserID: created.ID, TenantID: f.tenantA.ID, Email: u.email, Role: u.role,
		}
	}
	return &flowFixture{authzFixture: az}
}

func (ff *flowFixture) putPolicy(t *testing.T, typ string, body map[string]any) {
	t.Helper()
	rec := ff.sendJSON(t, http.MethodPut, "/api/v1/approval-policies/"+typ, "token-a-owner", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("put %s policy = %d: %s", typ, rec.Code, rec.Body)
	}
}

// flowRow reads the engine row for a source row.
func (ff *flowFixture) flowRow(t *testing.T, kind string, sourceID string) (id uuid.UUID, status string, stage int, version int, previous *uuid.UUID) {
	t.Helper()
	if err := ff.env.AdminConn(t).QueryRow(t.Context(), `
		select id, status, current_stage, version, previous_id from approval_flow_requests
		where tenant_id = $1 and source_kind = $2 and source_id = $3`,
		ff.tenantA.ID, kind, sourceID).Scan(&id, &status, &stage, &version, &previous); err != nil {
		t.Fatalf("read engine row for %s %s: %v", kind, sourceID, err)
	}
	return
}

func (ff *flowFixture) eventKinds(t *testing.T, requestID uuid.UUID) []string {
	t.Helper()
	rows, err := ff.env.AdminConn(t).Query(t.Context(),
		`select kind from approval_flow_events where tenant_id = $1 and request_id = $2 order by at, id`,
		ff.tenantA.ID, requestID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

func approvalflowOpen(author, triggerer uuid.UUID) approvalflow.Open {
	return approvalflow.Open{
		RequestType: approvalflow.TypeAutomationAction, Title: "Isolate 3 devices",
		RequestedBy: &author, ExcludedDeciders: []uuid.UUID{author, triggerer},
		RiskLevel: "R4", RecoveryPlan: "release the isolation from the device page",
		SourceKind: store.FlowSourceAutomation,
	}
}

func has(list []string, want string) bool {
	for _, x := range list {
		if x == want {
			return true
		}
	}
	return false
}

// Under the default policy a two-person change behaves exactly as before:
// one approval by a different person applies it at once. The engine keeps
// the history beside it.
func TestDefaultPolicyKeepsTheTwoPersonRuleAndRecordsHistory(t *testing.T) {
	ff := newFlowFixture(t)
	setChangeMode(t, ff.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, ff.fixture)

	rec := ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "ok"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, ff.fixture); got != changeEvents {
		t.Fatalf("event_days = %v after one approval, want %d", got, changeEvents)
	}
	fid, status, _, _, _ := ff.flowRow(t, store.FlowSourceChange, id)
	if status != store.FlowApproved {
		t.Errorf("engine row status = %q, want approved", status)
	}
	if kinds := ff.eventKinds(t, fid); !has(kinds, "submitted") || !has(kinds, "approved") {
		t.Errorf("history = %v, want submitted ... approved", kinds)
	}
	if n := ff.countAudit(t, "approval.stage_approve"); n != 0 {
		t.Errorf("default policy wrote %d stage approvals", n)
	}
}

// A two-stage policy on configuration changes: the owner, then any admin
// other than the requester. The change applies only after both, and the
// owner cannot approve the second stage too.
func TestMultiStagePolicyHoldsAChangeUntilEveryStageApproves(t *testing.T) {
	ff := newFlowFixture(t)
	ff.putPolicy(t, "configuration_change", map[string]any{
		"stages": []map[string]any{
			{"name": "Owner", "mode": "any", "approvers": []map[string]any{{"kind": "user", "value": "owner@alpha.example"}}},
			{"name": "Admins", "mode": "any", "approvers": []map[string]any{{"kind": "role", "value": "admin"}, {"kind": "role", "value": "owner"}}},
		},
	})
	setChangeMode(t, ff.fixture, "retention.change", "two_person")
	before := eventDaysNow(t, ff.fixture)
	id := requestRetentionChange(t, ff.fixture)

	// Not the second stage's turn yet: admin2 is not the owner.
	rec := ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-admin2", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin2 at stage 1 = %d, want 403: %s", rec.Code, rec.Body)
	}
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{"note": "stage one"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("owner at stage 1 = %d, want 202: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, ff.fixture); got != before {
		t.Fatalf("event_days = %v after stage 1, want %v (nothing applied)", got, before)
	}
	fid, status, stage, _, _ := ff.flowRow(t, store.FlowSourceChange, id)
	if status != store.FlowPending || stage != 1 {
		t.Fatalf("engine row = %s at stage %d, want pending at stage 1", status, stage)
	}
	// The owner approved stage 1, so stage 2 needs someone else.
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "earlier stage") {
		t.Fatalf("owner at stage 2 = %d, want 403 earlier stage: %s", rec.Code, rec.Body)
	}
	// Nor the requester.
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("requester = %d, want 403", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a-admin2", map[string]any{"note": "stage two"})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin2 at stage 2 = %d: %s", rec.Code, rec.Body)
	}
	if got := eventDaysNow(t, ff.fixture); got != changeEvents {
		t.Errorf("event_days = %v after both stages, want %d", got, changeEvents)
	}
	_, status, _, _, _ = ff.flowRow(t, store.FlowSourceChange, id)
	if status != store.FlowApproved {
		t.Errorf("engine row = %s, want approved", status)
	}
	kinds := ff.eventKinds(t, fid)
	for _, want := range []string{"submitted", "stage_approved", "stage_completed", "approved"} {
		if !has(kinds, want) {
			t.Errorf("history %v lacks %s", kinds, want)
		}
	}

	// The unified inbox shows it with its two stages done.
	body := decode(t, ff.do(t, http.MethodGet, "/api/v1/approval-inbox/"+fid.String(), "token-a-owner").Body)
	stages, _ := body["stages"].([]any)
	if len(stages) != 2 {
		t.Fatalf("inbox stages = %v", body["stages"])
	}
	for _, s := range stages {
		if s.(map[string]any)["state"] != "done" {
			t.Errorf("stage %v not done", s)
		}
	}
}

// A denial carries a reason; the requester resubmits, and the new request
// is version 2 of the same history.
func TestRejectedChangeIsResubmittedAsTheNextVersion(t *testing.T) {
	ff := newFlowFixture(t)
	setChangeMode(t, ff.fixture, "retention.change", "two_person")
	id := requestRetentionChange(t, ff.fixture)
	rec := ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/deny", "token-a-owner", map[string]any{"note": "not during the audit"})
	if rec.Code != http.StatusOK {
		t.Fatalf("deny = %d: %s", rec.Code, rec.Body)
	}
	oldFlow, status, _, _, _ := ff.flowRow(t, store.FlowSourceChange, id)
	if status != store.FlowRejected {
		t.Fatalf("engine row = %s, want rejected", status)
	}
	// Someone else cannot resubmit it.
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/resubmit", "token-a-owner", map[string]any{"reason": "the audit has now closed"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("resubmit by another = %d, want 403: %s", rec.Code, rec.Body)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+oldFlow.String()+"/resubmit", "token-a", map[string]any{"reason": "the audit has now closed"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("resubmit = %d: %s", rec.Code, rec.Body)
	}
	newID, _ := decode(t, rec.Body)["id"].(string)
	_, status, _, version, prev := ff.flowRow(t, store.FlowSourceChange, newID)
	if status != store.FlowPending || version != 2 || prev == nil || *prev != oldFlow {
		t.Fatalf("resubmitted engine row = %s v%d prev %v, want pending v2 prev %s", status, version, prev, oldFlow)
	}
	// Resubmitting a pending one is refused.
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+newID+"/resubmit", "token-a", map[string]any{"reason": "again and again"})
	if rec.Code != http.StatusConflict {
		t.Errorf("resubmit pending = %d, want 409", rec.Code)
	}
	// And the new one still applies on one approval.
	rec = ff.sendJSON(t, http.MethodPost, changeBackend+"/"+newID+"/approve", "token-a-owner", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve v2 = %d: %s", rec.Code, rec.Body)
	}
}

// A native request with an SLA: before it lapses the escalation approver
// cannot decide; after the sweep escalates it, they can, alone.
func TestNativeRequestEscalatesWhenItsSLALapses(t *testing.T) {
	ff := newFlowFixture(t)
	ff.putPolicy(t, "temporary_access", map[string]any{
		"stages": []map[string]any{{
			"name": "Finance", "mode": "all", "sla_hours": 1, "reminder_hours": 1,
			"approvers":   []map[string]any{{"kind": "department", "value": "Finance"}, {"kind": "role", "value": "admin"}},
			"escalate_to": map[string]any{"kind": "role", "value": "owner"},
		}},
	})
	// The approver is in Finance.
	rec := ff.sendJSON(t, http.MethodPut, "/api/v1/users/"+ff.ids["approver"].String()+"/department", "token-a", map[string]any{"department": "Finance"})
	if rec.Code != http.StatusOK {
		t.Fatalf("set department = %d: %s", rec.Code, rec.Body)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests", "token-a-analyst", map[string]any{
		"request_type": "temporary_access", "title": "Admin on build server for 2 hours",
		"reason": "rotate the signing certificate before it expires",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("submit = %d: %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["id"].(string)

	// The finance approver fills their entry; the stage still needs an admin.
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a-approver", map[string]any{"approve": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("finance approver = %d, want 202: %s", rec.Code, rec.Body)
	}
	// The owner is only the escalation approver: not yet.
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a-owner", map[string]any{"approve": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("owner before escalation = %d, want 403: %s", rec.Code, rec.Body)
	}

	// Two hours pass.
	if _, err := ff.env.AdminConn(t).Exec(t.Context(), `
		update approval_flow_requests set stage_entered_at = now() - interval '2 hours', requested_at = now() - interval '2 hours'
		where tenant_id = $1 and id = $2`, ff.tenantA.ID, id); err != nil {
		t.Fatal(err)
	}
	if err := ff.server.Flow().Tick(t.Context(), store.FlowSourceStatusTx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	fid := uuid.MustParse(id)
	kinds := ff.eventKinds(t, fid)
	if !has(kinds, "escalated") || !has(kinds, "reminder") {
		t.Fatalf("history after the sweep = %v, want escalated and reminder", kinds)
	}
	if n := ff.countAudit(t, "approval.escalated"); n != 1 {
		t.Errorf("approval.escalated audit rows = %d, want 1", n)
	}
	// A second sweep does not escalate again.
	if err := ff.server.Flow().Tick(t.Context(), store.FlowSourceStatusTx); err != nil {
		t.Fatal(err)
	}
	if n := ff.countAudit(t, "approval.escalated"); n != 1 {
		t.Errorf("escalated twice: %d audit rows", n)
	}

	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a-owner", map[string]any{"approve": true, "note": "escalated"})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner after escalation = %d: %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["request"].(map[string]any)["status"]; got != store.FlowApproved {
		t.Errorf("status = %v, want approved", got)
	}
}

// Native rejection needs a reason; the requester resubmits a new version.
// The requester can see their own requests in the inbox, and nobody else's.
func TestNativeRejectionNeedsAReasonAndResubmits(t *testing.T) {
	ff := newFlowFixture(t)
	rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests", "token-a-analyst", map[string]any{
		"request_type": "driver", "title": "Install the vendor's printer driver",
		"reason": "the finance floor printer needs it", "detail": map[string]any{"vendor": "Acme", "version": "4.2"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("submit = %d: %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec.Body)["id"].(string)
	// The requester cannot decide their own.
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a-analyst", map[string]any{"approve": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("self decide = %d, want 403", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a", map[string]any{"approve": false})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reject without reason = %d, want 400", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a", map[string]any{"approve": false, "note": "use the signed build"})
	if rec.Code != http.StatusOK {
		t.Fatalf("reject = %d: %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["request"].(map[string]any)["rejection_reason"]; got != "use the signed build" {
		t.Errorf("rejection_reason = %v", got)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/resubmit", "token-a-analyst", map[string]any{"reason": "now the signed 4.3 build"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("resubmit = %d: %s", rec.Code, rec.Body)
	}
	v2 := decode(t, rec.Body)
	if v2["version"].(float64) != 2 || v2["previous_id"] != id {
		t.Errorf("resubmitted = v%v prev %v", v2["version"], v2["previous_id"])
	}
	// The analyst holds approval.decide, so reads the whole inbox; the
	// auditor reads it too. Tenant B sees none of it.
	body := decode(t, ff.do(t, http.MethodGet, "/api/v1/approval-inbox/"+v2["id"].(string), "token-a").Body)
	if vs, _ := body["versions"].([]any); len(vs) != 2 {
		t.Errorf("versions = %v, want 2", body["versions"])
	}
	if rec := ff.do(t, http.MethodGet, "/api/v1/approval-inbox/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reads tenant A's request: %d", rec.Code)
	}
	list := decode(t, ff.do(t, http.MethodGet, "/api/v1/approval-inbox", "token-b").Body)
	if rows, _ := list["requests"].([]any); len(rows) != 0 {
		t.Errorf("tenant B inbox = %v", rows)
	}
}

// The emergency override: only where the policy allows, only an owner, with
// a real reason; loudly audited.
func TestEmergencyOverrideIsOwnerOnlyAndAudited(t *testing.T) {
	ff := newFlowFixture(t)
	submit := func() string {
		rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests", "token-a-analyst", map[string]any{
			"request_type": "firmware", "title": "BIOS update for the lab laptops", "reason": "fixes the boot-guard vulnerability",
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("submit = %d: %s", rec.Code, rec.Body)
		}
		id, _ := decode(t, rec.Body)["id"].(string)
		return id
	}
	const reason = "actively exploited, the CAB cannot meet before Monday"
	id := submit()
	rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/emergency", "token-a-owner", map[string]any{"reason": reason})
	if rec.Code != http.StatusConflict {
		t.Fatalf("emergency under the default policy = %d, want 409: %s", rec.Code, rec.Body)
	}
	ff.putPolicy(t, "firmware", map[string]any{
		"allow_emergency": true,
		"stages": []map[string]any{
			{"name": "CAB", "mode": "all", "approvers": []map[string]any{{"kind": "group", "value": "cab"}, {"kind": "role", "value": "owner"}}},
		},
	})
	id = submit()
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/emergency", "token-a", map[string]any{"reason": reason})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin emergency = %d, want 403", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/emergency", "token-a-owner", map[string]any{"reason": "urgent"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short reason = %d, want 400", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/emergency", "token-a-owner", map[string]any{"reason": reason})
	if rec.Code != http.StatusOK {
		t.Fatalf("emergency = %d: %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["request"].(map[string]any)["status"]; got != store.FlowEmergencyApproved {
		t.Errorf("status = %v, want emergency_approved", got)
	}
	if n := ff.countAudit(t, "approval.emergency_override"); n != 1 {
		t.Errorf("approval.emergency_override rows = %d, want 1", n)
	}
	if !has(ff.eventKinds(t, uuid.MustParse(id)), "emergency") {
		t.Error("history lacks the emergency event")
	}
	var notices int
	if err := ff.env.AdminConn(t).QueryRow(t.Context(),
		`select count(*) from notifications where tenant_id = $1 and kind = 'approval.emergency'`, ff.tenantA.ID).Scan(&notices); err != nil {
		t.Fatal(err)
	}
	if notices == 0 {
		t.Error("no owner or admin was told about the emergency approval")
	}
}

// An endpoint request under a policy needing two approvals: the first
// decision is recorded and the request stays pending on the device's
// queue; the second applies it.
func TestEndpointRequestNeedsEveryApprovalThePolicyAsks(t *testing.T) {
	ff := newFlowFixture(t)
	ff.putPolicy(t, "sensitive_data_transfer", map[string]any{
		"stages": []map[string]any{{"name": "Two of the team", "mode": "any", "min_approvals": 2,
			"approvers": []map[string]any{{"kind": "role", "value": "admin"}, {"kind": "role", "value": "owner"}}}},
	})
	req := ff.createApproval(t, "flow-two")
	rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a", map[string]any{"approve": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first approval = %d, want 202: %s", rec.Code, rec.Body)
	}
	got, err := ff.env.DB.GetApprovalRequest(context.Background(), ff.tenantA.ID, req.ID)
	if err != nil || got.Status != store.ApprovalPending {
		t.Fatalf("request after one approval = %v %v, want pending", got.Status, err)
	}
	// The same admin again: refused.
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a", map[string]any{"approve": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("same approver twice = %d, want 403", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPost, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a-owner", map[string]any{"approve": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("second approval = %d: %s", rec.Code, rec.Body)
	}
	got, _ = ff.env.DB.GetApprovalRequest(context.Background(), ff.tenantA.ID, req.ID)
	if got.Status != store.ApprovalApproved {
		t.Errorf("request = %s, want approved", got.Status)
	}
	_, status, _, _, _ := ff.flowRow(t, store.FlowSourceEndpoint, req.ID.String())
	if status != store.FlowApproved {
		t.Errorf("engine row = %s, want approved", status)
	}
}

// An automation action waiting for approval (PRD 18 through PRD 17): the
// workflow's author and the run's triggerer may not decide it, and it is
// decided in the inbox like a native request.
func TestAutomationApprovalKeepsSeparationOfDuties(t *testing.T) {
	ff := newFlowFixture(t)
	author := ff.ids["admin2"]
	var admin uuid.UUID
	if err := ff.env.AdminConn(t).QueryRow(t.Context(),
		`select id from users where tenant_id = $1 and email = 'admin@alpha.example'`, ff.tenantA.ID).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	r, err := ff.server.Flow().SubmitSystem(t.Context(), ff.tenantA.ID, approvalflowOpen(author, admin))
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	id := r.ID.String()
	for _, tok := range []string{"token-a-admin2", "token-a"} {
		rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", tok, map[string]any{"approve": true})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s (author or triggerer) = %d, want 403: %s", tok, rec.Code, rec.Body)
		}
	}
	rec := ff.sendJSON(t, http.MethodPost, "/api/v1/approval-requests/"+id+"/decide", "token-a-owner", map[string]any{"approve": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner = %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, ff.do(t, http.MethodGet, "/api/v1/approval-inbox/"+id, "token-a-owner").Body)
	if body["recovery_plan"] != "release the isolation from the device page" || body["risk_level"] != "R4" {
		t.Errorf("recovery plan and risk not on the request: %v %v", body["recovery_plan"], body["risk_level"])
	}
}

// Policies: validated, versioned, audited, and only approval.configure.
func TestApprovalPolicyEditingIsValidatedAndVersioned(t *testing.T) {
	ff := newFlowFixture(t)
	rec := ff.sendJSON(t, http.MethodPut, "/api/v1/approval-policies/usb_access", "token-a-analyst", map[string]any{
		"stages": []map[string]any{{"mode": "any", "approvers": []map[string]any{{"kind": "role", "value": "admin"}}}},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("analyst put = %d, want 403", rec.Code)
	}
	rec = ff.sendJSON(t, http.MethodPut, "/api/v1/approval-policies/usb_access", "token-a-owner", map[string]any{
		"stages": []map[string]any{{"mode": "any", "approvers": []map[string]any{{"kind": "role", "value": "root"}}}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy = %d, want 400", rec.Code)
	}
	body := map[string]any{"stages": []map[string]any{{"mode": "any", "approvers": []map[string]any{{"kind": "role", "value": "admin"}}}}}
	ff.putPolicy(t, "usb_access", body)
	ff.putPolicy(t, "usb_access", body)
	list := decode(t, ff.do(t, http.MethodGet, "/api/v1/approval-policies", "token-a-auditor").Body)
	var usb map[string]any
	for _, p := range list["policies"].([]any) {
		if p.(map[string]any)["request_type"] == "usb_access" {
			usb = p.(map[string]any)
		}
	}
	if usb == nil || usb["version"].(float64) != 2 || usb["default"] == true {
		t.Fatalf("usb policy = %v, want saved version 2", usb)
	}
	if n := ff.countAudit(t, "approval_policy.update"); n != 2 {
		t.Errorf("approval_policy.update rows = %d, want 2", n)
	}
	if rec := ff.do(t, http.MethodDelete, "/api/v1/approval-policies/usb_access", "token-a-owner"); rec.Code != http.StatusOK {
		t.Fatalf("reset = %d", rec.Code)
	}
	var versions int
	if err := ff.env.AdminConn(t).QueryRow(t.Context(),
		`select count(*) from approval_policy_versions where tenant_id = $1 and request_type = 'usb_access'`, ff.tenantA.ID).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 2 {
		t.Errorf("history keeps %d versions after reset, want 2", versions)
	}
}
