package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// PRD Part H, P3 through the HTTP surface, against a real database: the
// internet-facing flag, a pass that finds a platform anomaly and proposes a
// remediation, and the proposal going through the approval engine before
// anyone may mark it applied (Rule 14).

type insightProposal struct {
	ID                string     `json:"id"`
	Rule              string     `json:"rule"`
	Action            string     `json:"action"`
	RiskLevel         string     `json:"risk_level"`
	Status            string     `json:"status"`
	TargetID          string     `json:"target_id"`
	ApprovalRequestID *uuid.UUID `json:"approval_request_id"`
	NeedsApproval     bool       `json:"needs_approval"`
}

func TestInsightsPassProposesAndTheApprovalEngineGatesIt(t *testing.T) {
	ff := newFlowFixture(t)
	f := ff.fixture
	ctx := context.Background()
	admin := f.env.AdminConn(t)
	tenant := f.tenantA.ID

	var laptop uuid.UUID
	if err := admin.QueryRow(ctx, `select id from devices where tenant_id = $1 and hostname = 'alpha-laptop'`, tenant).Scan(&laptop); err != nil {
		t.Fatal(err)
	}

	// The internet-facing flag is an administrator's, and audited.
	path := "/api/v1/devices/" + laptop.String() + "/internet-facing"
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a-analyst", map[string]any{"internet_facing": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst flag = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing value = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{"internet_facing": true}); rec.Code != http.StatusOK {
		t.Fatalf("admin flag = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/devices/"+uuid.NewString()+"/internet-facing", "token-a", map[string]any{"internet_facing": true}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown device = %d", rec.Code)
	}
	var flagged bool
	if err := admin.QueryRow(ctx, `select internet_facing from devices where id = $1`, laptop).Scan(&flagged); err != nil || !flagged {
		t.Fatalf("flag stored = %v %v", flagged, err)
	}

	// A site of five devices that checked in every day for two weeks and
	// not at all in the last 24 hours.
	now := time.Now().UTC()
	devices := []uuid.UUID{laptop}
	for i := 0; i < 4; i++ {
		d, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant, MachineID: fmt.Sprintf("site-%d", i),
			Hostname: fmt.Sprintf("site-pc-%d", i), OS: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		devices = append(devices, d.ID)
	}
	for _, d := range devices {
		for day := 2; day <= 14; day++ {
			if _, err := admin.Exec(ctx, `insert into device_checkins (tenant_id, device_id, seen_at, agent_version, bundle_version)
				values ($1, $2, $3, '1.0.0', 1)`, tenant, d, now.Add(-time.Duration(day)*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Four copies of restricted data to USB on the laptop in two days,
	// while a USB exception is in force on it.
	for i := 0; i < 4; i++ {
		if _, err := admin.Exec(ctx, `insert into events (id, tenant_id, event_id, device_id, occurred_at, channel,
			operation, verdict, label, actor_user) values ($1, $2, $3, $4, $5, 'usb', 'copy', 'allow', 'RESTRICTED', 'asha')`,
			uuid.New(), tenant, fmt.Sprintf("usb-%d", i), laptop, now.Add(-time.Duration(i+1)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	grantID := uuid.New()
	if _, err := admin.Exec(ctx, `insert into exception_grants (id, tenant_id, device_id, policy_id, policy_name, source,
		code_seq, duration, starts_at, expires_at, channel) values ($1, $2, $3, $4, 'USB control', 'offline_code', 1, '1w', $5, $6, 'usb')`,
		grantID, tenant, laptop, uuid.New(), now.Add(-time.Hour), now.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Running a pass is an administrator's.
	if rec := f.do(t, http.MethodPost, "/api/v1/insights/run", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst run = %d", rec.Code)
	}
	rec := f.do(t, http.MethodPost, "/api/v1/insights/run", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	var res struct {
		Platform  int  `json:"platform"`
		Proposals int  `json:"proposals_new"`
		Alerted   int  `json:"alerted"`
		Patch     bool `json:"patch_plane"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.Platform != 1 || res.Proposals != 1 || res.Alerted != 1 || res.Patch {
		t.Fatalf("pass = %+v", res)
	}
	// A second pass raises nothing new and tells nobody twice.
	rec = f.do(t, http.MethodPost, "/api/v1/insights/run", "token-a")
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res.Proposals != 0 || res.Alerted != 0 {
		t.Fatalf("second pass = %+v", res)
	}

	// The platform finding, with its arithmetic, for the readers of reports.
	rec = f.do(t, http.MethodGet, "/api/v1/insights/findings?area=platform", "token-a-auditor")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "checkin_drop") ||
		!strings.Contains(rec.Body.String(), "usual day (median)") {
		t.Fatalf("platform findings = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/insights/findings?area=nope", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad area = %d", rec.Code)
	}
	// Behaviour indicators name people: incident.triage, not export.read.
	if rec := f.do(t, http.MethodGet, "/api/v1/insights/findings?area=behaviour", "token-a-analyst"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"review_only":true`) {
		t.Fatalf("analyst behaviour = %d %s", rec.Code, rec.Body)
	}
	// Another workspace sees none of it.
	if rec := f.do(t, http.MethodGet, "/api/v1/insights/findings?area=platform", "token-b"); strings.Contains(rec.Body.String(), "checkin_drop") {
		t.Fatalf("tenant B sees tenant A's finding: %s", rec.Body)
	}

	// The USB rule's proposal: R3, so it needs the approval engine.
	rec = f.do(t, http.MethodGet, "/api/v1/insights/proposals", "token-a")
	var list struct {
		Proposals []insightProposal `json:"proposals"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Proposals) != 1 {
		t.Fatalf("proposals = %s", rec.Body)
	}
	p := list.Proposals[0]
	if p.Rule != "repeated_usb_exfil" || p.Action != "exception.revoke" || p.RiskLevel != "R3" || !p.NeedsApproval ||
		p.Status != "proposed" || p.TargetID != grantID.String() {
		t.Fatalf("proposal = %+v", p)
	}
	base := "/api/v1/insights/proposals/" + p.ID
	if rec := f.sendJSON(t, http.MethodPost, base+"/applied", "token-a", map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("applied before approval = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, base+"/submit", "token-a", map[string]any{"reason": "short"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("short reason = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, base+"/submit", "token-a-analyst", map[string]any{"reason": "repeated copies to USB"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst submit = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPost, base+"/submit", "token-a", map[string]any{"reason": "repeated restricted copies to USB under the exception"})
	if rec.Code != http.StatusOK {
		t.Fatalf("submit = %d %s", rec.Code, rec.Body)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Status != "submitted" || p.ApprovalRequestID == nil {
		t.Fatalf("submitted = %+v", p)
	}
	var reqType, riskLevel, status string
	if err := admin.QueryRow(ctx, `select request_type, risk_level, status from approval_flow_requests where id = $1`,
		*p.ApprovalRequestID).Scan(&reqType, &riskLevel, &status); err != nil {
		t.Fatal(err)
	}
	if reqType != "automation_action" || riskLevel != "R3" || status != "pending" {
		t.Fatalf("approval request = %s %s %s", reqType, riskLevel, status)
	}
	// Submitted twice is a conflict; still not appliable.
	if rec := f.sendJSON(t, http.MethodPost, base+"/submit", "token-a", map[string]any{"reason": "again and again and again"}); rec.Code != http.StatusConflict {
		t.Fatalf("resubmit = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, base+"/applied", "token-a", map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("applied while pending = %d", rec.Code)
	}
	// The requester cannot decide it; the owner can.
	reqPath := "/api/v1/approval-requests/" + p.ApprovalRequestID.String() + "/decide"
	if rec := f.sendJSON(t, http.MethodPost, reqPath, "token-a", map[string]any{"approve": true}); rec.Code == http.StatusOK {
		t.Fatalf("self-approval = %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, reqPath, "token-a-owner", map[string]any{"approve": true}); rec.Code != http.StatusOK {
		t.Fatalf("owner decide = %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/insights/proposals?status=approved", "token-a")
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Proposals) != 1 || list.Proposals[0].Status != "approved" {
		t.Fatalf("after approval = %s", rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPost, base+"/applied", "token-a", map[string]any{"note": "revoked from the device page"}); rec.Code != http.StatusOK {
		t.Fatalf("applied = %d %s", rec.Code, rec.Body)
	}

	// The database itself refuses an approved R3 proposal with no request.
	_, err := admin.Exec(ctx, `insert into remediation_proposals (id, tenant_id, rule, action, risk_level, title, status, dedupe_key)
		values ($1, $2, 'x', 'patch.emergency_ring', 'R3', 't', 'approved', 'k')`, uuid.New(), tenant)
	if err == nil || !strings.Contains(err.Error(), "remediation_proposals_gated") {
		t.Fatalf("ungated insert = %v", err)
	}

	// Every act is in the audit log.
	var n int
	if err := admin.QueryRow(ctx, `select count(*) from audit_log where tenant_id = $1 and action in
		('device.internet_facing', 'remediation.propose', 'remediation.submit', 'remediation.applied', 'insight.run')`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 5 {
		t.Fatalf("audit rows = %d", n)
	}
}

func TestInsightsReadsAnswerWithoutAPatchPlane(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(t, http.MethodGet, "/api/v1/insights/patch-priorities", "token-a"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("priorities without a patch plane = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/insights/executive?days=30", "token-a-auditor"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"sla_forecast"`) {
		t.Fatalf("executive = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/insights/executive", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst executive = %d", rec.Code)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/insights/evidence", "token-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"nist-csf"`) ||
		!strings.Contains(rec.Body.String(), `"report":"agent_health"`) {
		t.Fatalf("evidence = %d %.300s", rec.Code, rec.Body)
	}

	// Data at rest: an endpoint finding with an owner and a digest from the
	// agent, scored and flagged.
	ctx := context.Background()
	var dev uuid.UUID
	if err := f.env.AdminConn(t).QueryRow(ctx, `select id from devices where tenant_id = $1 limit 1`, f.tenantA.ID).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	old := time.Now().AddDate(-2, 0, 0)
	digest := strings.Repeat("0f", 32)
	if _, err := f.env.DB.UpsertFindings(ctx, f.tenantA.ID, "g1", []store.IncomingFinding{
		{DeviceID: dev, Path: `C:\Users\Public\a.csv`, SizeBytes: 10, ModifiedAt: &old, Label: "HIGHLY_RESTRICTED",
			Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`), Owner: `CORP\gone`, ContentSHA256: digest},
		{DeviceID: dev, Path: `C:\Users\Public\b.csv`, SizeBytes: 10, Label: "RESTRICTED",
			Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`), Owner: `CORP\analyst`, ContentSHA256: digest},
	}); err != nil {
		t.Fatal(err)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/insights/data-exposure", "token-a")
	var out struct {
		Rows []struct {
			Path        string `json:"path"`
			Score       int    `json:"score"`
			Stale       bool   `json:"stale"`
			Duplicates  int    `json:"duplicates"`
			OwnerStatus string `json:"owner_status"`
		} `json:"rows"`
		Summary struct {
			Stale, Duplicated, Orphaned int
		} `json:"summary"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || len(out.Rows) != 2 || out.Rows[0].Score != 24 || !out.Rows[0].Stale ||
		out.Rows[0].Duplicates != 1 || out.Rows[0].OwnerStatus != "orphaned" || out.Rows[1].OwnerStatus != "in_directory" {
		t.Fatalf("exposure = %d %s", rec.Code, rec.Body)
	}
	if out.Summary.Stale != 1 || out.Summary.Duplicated != 2 || out.Summary.Orphaned != 1 {
		t.Fatalf("summary = %+v", out.Summary)
	}
}
