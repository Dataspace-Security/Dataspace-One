package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// PRD 39 discovery remediation, end to end against the database: preview,
// bounded bulk run, signed commands, delete behind a second person, device
// answers, undo, exposure, and the owner workflow.

type remediationFixture struct {
	*fixture
	verifier stubVerifier
	device   uuid.UUID
}

func newRemediationFixture(t *testing.T) *remediationFixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		verifier = o.Auth.(stubVerifier)
		o.ConsoleURL = "https://console.example"
	})
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner"}
	devices, err := f.env.DB.ListDevices(t.Context(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v", err)
	}
	return &remediationFixture{fixture: f, verifier: verifier, device: devices[0].ID}
}

func (f *remediationFixture) seedFindings(t *testing.T, paths ...string) {
	t.Helper()
	var in []store.IncomingFinding
	for _, p := range paths {
		in = append(in, store.IncomingFinding{
			DeviceID: f.device, Path: p, SizeBytes: 1024, Label: "RESTRICTED",
			Matches: json.RawMessage(`{"aadhaar": 3}`), Datasets: json.RawMessage(`[]`),
		})
	}
	if _, err := f.env.DB.UpsertFindings(t.Context(), f.tenantA.ID, "gen-1", in); err != nil {
		t.Fatal(err)
	}
}

func (f *remediationFixture) remediateCommands(t *testing.T) []store.Command {
	t.Helper()
	cmds, err := f.env.DB.PendingCommands(t.Context(), f.tenantA.ID, f.device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Command
	for _, c := range cmds {
		if c.Kind == protocol.CommandKindRemediate && c.CompletedAt == nil {
			out = append(out, c)
		}
	}
	return out
}

func (f *remediationFixture) openGrant(t *testing.T, c store.Command) protocol.RemediationGrant {
	t.Helper()
	var p protocol.RemediatePayload
	if err := json.Unmarshal(c.Payload, &p); err != nil {
		t.Fatal(err)
	}
	key, err := f.env.DB.ActiveSigningKey(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.Grant.Open(key.PublicKey, f.device.String(), time.Now())
	if err != nil {
		t.Fatalf("grant does not open under the tenant key: %v", err)
	}
	return g
}

// answer completes a command as the device would.
func (f *remediationFixture) answer(t *testing.T, c store.Command, res protocol.RemediateResult, errMsg string) {
	t.Helper()
	var raw json.RawMessage
	if errMsg == "" {
		raw, _ = json.Marshal(res)
	}
	if err := f.env.DB.CompleteCommand(t.Context(), f.tenantA.ID, f.device, c.ID, raw, errMsg); err != nil {
		t.Fatal(err)
	}
}

func (f *remediationFixture) actions(t *testing.T, query string) []map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/remediation/actions"+query, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("actions = %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Actions []map[string]any `json:"actions"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.Actions
}

func TestRemediationPreviewIsBoundedAndRunNeedsThePreviewedCount(t *testing.T) {
	f := newRemediationFixture(t)
	f.seedFindings(t, `C:\Users\priya\Documents\a.xlsx`, `C:\Users\priya\Documents\b.xlsx`, `C:\Users\priya\Desktop\c.csv`)
	req := map[string]any{"action": "encrypt", "filter": map[string]any{"label": "RESTRICTED"}}

	if rec := f.send(t, http.MethodPost, "/api/v1/remediation/preview", "token-a-analyst", req); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst preview = %d", rec.Code)
	}
	rec := f.send(t, http.MethodPost, "/api/v1/remediation/preview", "token-a", req)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body)
	}
	pv := decode(t, rec.Body)
	if pv["eligible"].(float64) != 3 || pv["matched"].(float64) != 3 || len(pv["sample_paths"].([]any)) != 3 ||
		len(pv["devices"].([]any)) != 1 || pv["over_limit"] != false {
		t.Fatalf("preview = %v", pv)
	}
	// The preview changed nothing.
	if n := len(f.remediateCommands(t)); n != 0 {
		t.Fatalf("a preview queued %d commands", n)
	}

	run := map[string]any{"action": "encrypt", "filter": map[string]any{"label": "RESTRICTED"},
		"reason": "restricted exports must not sit in clear text", "expect_count": 2}
	if rec := f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", run); rec.Code != http.StatusConflict {
		t.Fatalf("stale count = %d %s", rec.Code, rec.Body)
	}

	// The bound: a workspace that allows two files per run refuses three.
	settings := map[string]any{"move_dest_windows": `C:\Secure`, "move_dest_macos": "/Secure", "move_dest_linux": "/srv/secure",
		"undo_days": 7, "owner_deadline_days": 3, "max_bulk_targets": 2}
	if rec := f.send(t, http.MethodPut, "/api/v1/remediation/settings", "token-a", settings); rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	pv = decode(t, f.send(t, http.MethodPost, "/api/v1/remediation/preview", "token-a", req).Body)
	if pv["over_limit"] != true {
		t.Fatalf("over limit not reported: %v", pv)
	}
	run["expect_count"] = 2
	if rec := f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", run); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "narrow") {
		t.Fatalf("over-limit run = %d %s", rec.Code, rec.Body)
	}
	settings["max_bulk_targets"] = 500
	settings["move_dest_windows"] = `relative\path`
	if rec := f.send(t, http.MethodPut, "/api/v1/remediation/settings", "token-a", settings); rec.Code != http.StatusBadRequest {
		t.Fatalf("relative secure folder = %d", rec.Code)
	}
	settings["move_dest_windows"] = `C:\Secure`
	if rec := f.send(t, http.MethodPut, "/api/v1/remediation/settings", "token-a", settings); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}

	run["expect_count"] = 3
	rec = f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", run)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	cmds := f.remediateCommands(t)
	if len(cmds) != 3 {
		t.Fatalf("%d commands, want 3", len(cmds))
	}
	for _, c := range cmds {
		if g := f.openGrant(t, c); g.Action != protocol.RemediateEncrypt || g.ApprovalID != "" {
			t.Fatalf("grant = %+v", g)
		}
	}
	// Busy files are skipped by the next preview.
	pv = decode(t, f.send(t, http.MethodPost, "/api/v1/remediation/preview", "token-a", req).Body)
	if pv["eligible"].(float64) != 0 {
		t.Fatalf("busy files still eligible: %v", pv)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "discovery.remediate.encrypt")); n != 1 {
		t.Fatalf("audited %d times", n)
	}
}

func TestRemediationDeleteWaitsForASecondPersonAndCarriesTheApproval(t *testing.T) {
	f := newRemediationFixture(t)
	f.seedFindings(t, `C:\Users\priya\old-export.csv`)
	run := map[string]any{"action": "delete", "filter": map[string]any{"path_contains": "old-export"},
		"reason": "a stale export of customer records", "expect_count": 1}
	rec := f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", run)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	res := decode(t, rec.Body)
	if res["status"] != "pending_approval" {
		t.Fatalf("status = %v", res["status"])
	}
	approval := res["approval"].(map[string]any)["id"].(string)
	if n := len(f.remediateCommands(t)); n != 0 {
		t.Fatalf("a delete was sent before approval (%d commands)", n)
	}

	// The requester cannot approve their own delete; the mode cannot be lowered.
	if rec := f.send(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a", map[string]any{}); rec.Code == http.StatusOK {
		t.Fatal("self-approval went through")
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/change-approvals/settings", "token-a-owner",
		map[string]any{"action": store.ChangeActionDiscoveryDelete, "mode": "direct"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("lowering discovery.delete = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("owner approve = %d %s", rec.Code, rec.Body)
	}
	cmds := f.remediateCommands(t)
	if len(cmds) != 1 {
		t.Fatalf("%d delete commands, want 1", len(cmds))
	}
	g := f.openGrant(t, cmds[0])
	if g.Action != protocol.RemediateDelete || g.ApprovalID != approval {
		t.Fatalf("delete grant = %+v, want approval %s", g, approval)
	}
	f.answer(t, cmds[0], protocol.RemediateResult{ActionID: g.ActionID, Action: g.Action, SHA256: "ab"}, "")
	acts := f.actions(t, "")
	if len(acts) != 1 || acts[0]["status"] != "done" || acts[0]["undoable"] != false {
		t.Fatalf("after the device answered: %v", acts)
	}
}

func TestRemediationDeniedDeleteClosesTheBatch(t *testing.T) {
	f := newRemediationFixture(t)
	f.seedFindings(t, `C:\Users\priya\keep-me.csv`)
	res := decode(t, f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "delete", "filter": map[string]any{}, "reason": "clean the whole device", "expect_count": 1,
	}).Body)
	approval := res["approval"].(map[string]any)["id"].(string)
	if rec := f.send(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/deny", "token-a-owner", map[string]any{"note": "no"}); rec.Code != http.StatusOK {
		t.Fatalf("deny = %d %s", rec.Code, rec.Body)
	}
	acts := f.actions(t, "")
	if len(acts) != 1 || acts[0]["status"] != "denied" {
		t.Fatalf("after denial: %v", acts)
	}
	if n := len(f.remediateCommands(t)); n != 0 {
		t.Fatal("a denied delete was sent")
	}
}

func TestRemediationMoveCanBeUndoneInsideTheWindow(t *testing.T) {
	f := newRemediationFixture(t)
	src := `C:\Users\priya\Desktop\salaries.xlsx`
	f.seedFindings(t, src)
	findings, err := f.env.DB.ListFindings(t.Context(), f.tenantA.ID, store.FindingFilter{})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings: %v", err)
	}
	rec := f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "move", "filter": map[string]any{"finding_ids": []string{findings[0].ID.String()}},
		"reason": "salaries belong in the secure share", "expect_count": 1,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	cmds := f.remediateCommands(t)
	g := f.openGrant(t, cmds[0])
	if g.Action != protocol.RemediateMove || g.DestDir != store.DefaultRemediationSettings().MoveDestWindows {
		t.Fatalf("move grant = %+v", g)
	}
	moved := g.DestDir + `\salaries.xlsx`
	f.answer(t, cmds[0], protocol.RemediateResult{ActionID: g.ActionID, Action: g.Action, Path: moved}, "")

	hist := decode(t, f.do(t, http.MethodGet, "/api/v1/findings/"+findings[0].ID.String()+"/remediation", "token-a-auditor").Body)
	acts := hist["actions"].([]any)
	if len(acts) != 1 {
		t.Fatalf("history = %v", hist)
	}
	act := acts[0].(map[string]any)
	if act["status"] != "done" || act["undoable"] != true || act["result_path"] != moved {
		t.Fatalf("history row = %v", act)
	}
	id := act["id"].(string)

	if rec := f.send(t, http.MethodPost, "/api/v1/remediation/actions/"+id+"/undo", "token-a", map[string]any{"reason": "the owner needs it back"}); rec.Code != http.StatusAccepted {
		t.Fatalf("undo = %d %s", rec.Code, rec.Body)
	}
	cmds = f.remediateCommands(t)
	if len(cmds) != 1 {
		t.Fatalf("%d undo commands", len(cmds))
	}
	ug := f.openGrant(t, cmds[0])
	if ug.Action != protocol.RemediateRestoreMove || ug.Path != moved || ug.RestoreTo != src || ug.DestDir != g.DestDir {
		t.Fatalf("undo grant = %+v", ug)
	}
	f.answer(t, cmds[0], protocol.RemediateResult{ActionID: ug.ActionID, Action: ug.Action, Path: src}, "")
	if a := f.actions(t, ""); a[0]["status"] != "undone" {
		t.Fatalf("after undo: %v", a)
	}
	// Undone is final: a second undo is refused.
	if rec := f.send(t, http.MethodPost, "/api/v1/remediation/actions/"+id+"/undo", "token-a", map[string]any{"reason": "again please, twice"}); rec.Code != http.StatusConflict {
		t.Fatalf("second undo = %d", rec.Code)
	}

	// Outside the window: refused.
	f.seedFindings(t, `C:\Users\priya\Desktop\other.xlsx`)
	res := decode(t, f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "quarantine", "filter": map[string]any{"path_contains": "other.xlsx"},
		"reason": "quarantine the stray copy", "expect_count": 1,
	}).Body)
	qa := res["actions"].([]any)[0].(map[string]any)["id"].(string)
	qc := f.remediateCommands(t)
	f.answer(t, qc[0], protocol.RemediateResult{ActionID: qa, Action: protocol.RemediateQuarantine, QuarantineID: strings.Repeat("cd", 16)}, "")
	f.actions(t, "") // reconcile
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update remediation_actions set undo_until = now() - interval '1 minute' where id = $1`, qa); err != nil {
		t.Fatal(err)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/remediation/actions/"+qa+"/undo", "token-a", map[string]any{"reason": "too late to put it back"}); rec.Code != http.StatusConflict {
		t.Fatalf("undo after the window = %d", rec.Code)
	}

	// Exposure: one file remediated (quarantined), the moved-and-restored one exposed.
	exp := decode(t, f.do(t, http.MethodGet, "/api/v1/remediation/exposure", "token-a").Body)
	if exp["before"].(float64) != 2 || exp["exposed"].(float64) != 1 {
		t.Fatalf("exposure = %v", exp)
	}
}

func TestRemediationFailedCommandIsRecorded(t *testing.T) {
	f := newRemediationFixture(t)
	f.seedFindings(t, `C:\Users\priya\x.txt`)
	decode(t, f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "encrypt", "filter": map[string]any{}, "reason": "encrypt everything restricted", "expect_count": 1,
	}).Body)
	c := f.remediateCommands(t)[0]
	f.answer(t, c, protocol.RemediateResult{}, "the file is no longer there")
	a := f.actions(t, "?status=failed")
	if len(a) != 1 || a[0]["error"] != "the file is no longer there" {
		t.Fatalf("failed action = %v", a)
	}
}

var cleanupTokenRE = regexp.MustCompile(`/cleanup#(\S+)`)

func TestRemediationOwnerWorkflowKeepAndEscalate(t *testing.T) {
	f := newRemediationFixture(t)
	// The home folder names the owner; "admin" matches admin@alpha.example.
	f.seedFindings(t, `C:\Users\admin\Documents\aadhaar-list.xlsx`, `C:\Users\admin\Documents\pan-list.xlsx`)
	rec := f.send(t, http.MethodPost, "/api/v1/remediation/run", "token-a", map[string]any{
		"action": "notify_owner", "filter": map[string]any{}, "reason": "ask the owner what to do with these", "expect_count": 2,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	tasks, err := f.env.DB.ListCleanupTasks(t.Context(), f.tenantA.ID, store.CleanupFilter{})
	if err != nil || len(tasks) != 2 {
		t.Fatalf("tasks = %v %v", tasks, err)
	}
	for _, task := range tasks {
		if task.DeadlineAt == nil || task.OwnerEmail != "admin@alpha.example" {
			t.Fatalf("task = %+v", task)
		}
	}
	if f.mailer.count() != 2 {
		t.Fatalf("emails = %d", f.mailer.count())
	}
	last, _ := f.mailer.last()
	m := cleanupTokenRE.FindStringSubmatch(last.Body)
	if m == nil {
		t.Fatalf("no link in %q", last.Body)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/cleanup/keep", "", map[string]any{"token": m[1], "justification": "short"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("short justification = %d", rec.Code)
	}
	rec = f.send(t, http.MethodPost, "/api/v1/cleanup/keep", "", map[string]any{
		"token": m[1], "justification": "needed for the quarterly KYC audit until March",
	})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["status"] != "kept" {
		t.Fatalf("keep = %d", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "cleanup.owner_keep")); n != 1 {
		t.Fatalf("keep audited %d times", n)
	}

	// The other owner ignores theirs: past the deadline it escalates, once.
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update cleanup_tasks set deadline_at = now() - interval '1 hour' where status = 'open'`); err != nil {
		t.Fatal(err)
	}
	if body := decode(t, f.send(t, http.MethodPost, "/api/v1/cleanup-tasks/escalate", "token-a", nil).Body); body["escalated"].(float64) != 1 {
		t.Fatalf("escalate = %v", body)
	}
	if body := decode(t, f.send(t, http.MethodPost, "/api/v1/cleanup-tasks/escalate", "token-a", nil).Body); body["escalated"].(float64) != 0 {
		t.Fatalf("second escalate = %v", body)
	}
	exp := decode(t, f.do(t, http.MethodGet, "/api/v1/remediation/exposure", "token-a").Body)
	labels := exp["labels"].([]any)
	if len(labels) != 1 || labels[0].(map[string]any)["kept"].(float64) != 1 {
		t.Fatalf("exposure = %v", exp)
	}
}
