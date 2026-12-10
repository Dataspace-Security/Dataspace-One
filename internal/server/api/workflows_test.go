package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Automation workflows through the HTTP surface (PRD 18). Principals from
// newAuthzFixture: token-a is an admin, token-a-owner an owner,
// token-a-approver an analyst, token-a-auditor reads.

func tagWorkflow(name string) map[string]any {
	return map[string]any{"name": name, "description": "label card incidents", "definition": map[string]any{
		"trigger": map[string]any{"type": "incident_created"},
		"conditions": map[string]any{"match": "all", "rules": []any{
			map[string]any{"field": "severity", "op": "in", "value": []any{"high", "critical"}},
		}},
		"actions": []any{map[string]any{"type": "tag", "params": map[string]any{"tag": "card-data"}}},
	}}
}

func patchWorkflow(name string) map[string]any {
	return map[string]any{"name": name, "definition": map[string]any{
		"trigger": map[string]any{"type": "vulnerability_kev"},
		"actions": []any{
			map[string]any{"type": "collect_diagnostics", "params": map[string]any{"device_source": "group",
				"group_ids": []any{uuid.NewString()}}},
			map[string]any{"type": "start_patch_deployment", "params": map[string]any{
				"package_source": "trigger", "justification": "known exploited; the CAB pre-agreed fleet rings"}},
		},
	}}
}

func isolateWorkflow(name, plan string) map[string]any {
	a := map[string]any{"type": "isolate_device", "params": map[string]any{
		"device_source": "trigger", "duration_hours": 4, "reason": "contain a confirmed exfiltration"}}
	if plan != "" {
		a["recovery_plan"] = plan
	}
	return map[string]any{"name": name, "definition": map[string]any{
		"trigger": map[string]any{"type": "incident_changed"}, "actions": []any{a}}}
}

func workflowFrom(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	wf, _ := body["workflow"].(map[string]any)
	if wf == nil {
		t.Fatalf("no workflow in %v", body)
	}
	return wf
}

func TestWorkflowCatalogueShowsRiskLevelsAndParams(t *testing.T) {
	az := newAuthzFixture(t)
	rec := az.do(t, http.MethodGet, "/api/v1/workflows/catalogue", "token-a-approver")
	if rec.Code != http.StatusOK {
		t.Fatalf("catalogue = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	actions, _ := body["actions"].([]any)
	risks := map[string]string{}
	for _, a := range actions {
		m := a.(map[string]any)
		r, _ := m["risk"].(string)
		risks[m["type"].(string)] = r
		if _, ok := m["params"].([]any); !ok {
			t.Errorf("%v has no param schema", m["type"])
		}
	}
	if risks["isolate_device"] != "R4" || risks["start_patch_deployment"] != "R3" || risks["collect_diagnostics"] != "R0" ||
		risks["run_script"] != "" || len(actions) != 9 {
		t.Errorf("risks %v", risks)
	}
	tiers, _ := body["script_tier_risk"].(map[string]any)
	if tiers["read_only"] != "R2" || tiers["change"] != "R3" || tiers["high"] != "R4" {
		t.Errorf("tiers %v", tiers)
	}
	// The approval workflow engine (PRD 17) is the gate.
	if body["approvals_enabled"] != true {
		t.Error("the approval engine is not reported connected")
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/workflows/catalogue", "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor = %d", rec.Code)
	}
}

func TestWorkflowsAreSavedVersionedAndAudited(t *testing.T) {
	az := newAuthzFixture(t)
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a-approver", tagWorkflow("Tag card data")); rec.Code != http.StatusForbidden {
		t.Fatalf("an analyst saved a workflow: %d", rec.Code)
	}
	bad := tagWorkflow("Bad")
	bad["definition"].(map[string]any)["actions"] = []any{map[string]any{"type": "shell", "params": map[string]any{"cmd": "id"}}}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", bad); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "not in the action catalogue") {
		t.Fatalf("an action outside the catalogue = %d %s", rec.Code, rec.Body)
	}
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", tagWorkflow("Tag card data"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	wf := workflowFrom(t, decode(t, rec.Body))
	id := wf["id"].(string)
	if wf["enabled"] != false || wf["current_version"] != float64(1) {
		t.Fatalf("created %v", wf)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", tagWorkflow("Tag card data")); rec.Code != http.StatusConflict {
		t.Errorf("a duplicate name = %d", rec.Code)
	}

	next := tagWorkflow("Tag card data")
	next["base"] = 1
	next["note"] = "also medium"
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/versions", "token-a", next); rec.Code != http.StatusCreated {
		t.Fatalf("v2 = %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/versions", "token-a", next); rec.Code != http.StatusConflict {
		t.Fatalf("a stale base = %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/enable", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("enable = %d %s", rec.Code, rec.Body)
	}
	rec = az.do(t, http.MethodGet, "/api/v1/workflows/"+id, "token-a-approver")
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d", rec.Code)
	}
	got := decode(t, rec.Body)
	if v, _ := got["versions"].([]any); len(v) != 2 || workflowFrom(t, got)["enabled"] != true {
		t.Fatalf("detail %v", got)
	}
	for _, action := range []string{"workflow.create", "workflow.version", "workflow.enable"} {
		if len(az.auditActions(t, az.tenantA.ID, action)) != 1 {
			t.Errorf("no %s audit row", action)
		}
	}
	// Another tenant sees nothing.
	if rec := az.do(t, http.MethodGet, "/api/v1/workflows/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B = %d", rec.Code)
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/workflows", "token-b"); strings.Contains(rec.Body.String(), id) {
		t.Error("tenant B lists tenant A's workflow")
	}
}

func TestAWorkflowNeedsTheAuthorsOwnRightToEachAction(t *testing.T) {
	az := newAuthzFixture(t)
	// An admin does not hold device.isolate (the owner's until delegated).
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", isolateWorkflow("Contain", "release from Devices"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "device.isolate") {
		t.Fatalf("admin saved an isolation workflow: %d %s", rec.Code, rec.Body)
	}
	// R4 without a recovery plan is refused for anyone.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a-owner", isolateWorkflow("Contain", "")); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "recovery plan") {
		t.Fatalf("R4 without a plan = %d %s", rec.Code, rec.Body)
	}
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a-owner", isolateWorkflow("Contain", "Release from Devices; the SOC lead owns it."))
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner = %d %s", rec.Code, rec.Body)
	}
	id := workflowFrom(t, decode(t, rec.Body))["id"].(string)
	// The admin may switch it off but not on, nor run it.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/enable", "token-a", nil); rec.Code != http.StatusForbidden {
		t.Errorf("admin enabled it: %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/run", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("admin ran it: %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/disable", "token-a", nil); rec.Code != http.StatusOK {
		t.Errorf("admin could not switch it off: %d", rec.Code)
	}
}

func TestDryRunRunNowAndRunHistory(t *testing.T) {
	az := newAuthzFixture(t)
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", patchWorkflow("KEV patching"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := workflowFrom(t, decode(t, rec.Body))["id"].(string)

	rec = az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/dry-run", "token-a",
		map[string]any{"fields": map[string]any{"package_id": "KB5034441"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("dry run = %d %s", rec.Code, rec.Body)
	}
	preview := decode(t, rec.Body)
	steps, _ := preview["steps"].([]any)
	if len(steps) != 2 {
		t.Fatalf("preview %v", preview)
	}
	patch := steps[1].(map[string]any)
	// No pre-authorisation: the R3 step goes to the approval engine (PRD 17,
	// always connected), and the preview says so before anything runs.
	if patch["risk"] != "R3" || patch["gate"] != "ask_approval" || patch["target_count"] != float64(1) {
		t.Errorf("patch step %v", patch)
	}
	if runs, _ := az.env.DB.ListWorkflowRuns(context.Background(), az.tenantA.ID, nil, 10); len(runs) != 0 {
		t.Fatal("the dry run queued a run")
	}

	rec = az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/run", "token-a",
		map[string]any{"fields": map[string]any{"package_id": "KB5034441"}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	run, _ := decode(t, rec.Body)["run"].(map[string]any)
	if run["status"] != store.WorkflowRunQueued || run["version"] != float64(1) || run["triggered_by_email"] != "admin@alpha.example" {
		t.Fatalf("run %v", run)
	}
	rec = az.do(t, http.MethodGet, "/api/v1/workflow-runs?workflow_id="+id, "token-a-approver")
	if rec.Code != http.StatusOK {
		t.Fatalf("runs = %d", rec.Code)
	}
	if runs, _ := decode(t, rec.Body)["runs"].([]any); len(runs) != 1 {
		t.Fatalf("runs %v", runs)
	}
	rec = az.do(t, http.MethodGet, "/api/v1/workflow-runs/"+run["id"].(string), "token-a-approver")
	if rec.Code != http.StatusOK {
		t.Fatalf("run detail = %d", rec.Code)
	}
	detail := decode(t, rec.Body)
	logs, _ := detail["logs"].([]any)
	if len(logs) == 0 || !strings.Contains(logs[0].(map[string]any)["message"].(string), "started by hand") {
		t.Errorf("logs %v", logs)
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/workflow-runs/"+run["id"].(string), "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B read the run: %d", rec.Code)
	}
	if len(az.auditActions(t, az.tenantA.ID, "workflow.run_now")) != 1 {
		t.Error("the manual run was not audited")
	}
}

func TestOnlySomeoneOtherThanTheAuthorPreauthorises(t *testing.T) {
	az := newAuthzFixture(t)
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", patchWorkflow("KEV patching"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := workflowFrom(t, decode(t, rec.Body))["id"].(string)
	path := "/api/v1/workflows/" + id + "/versions/1/preauthorise"
	body := map[string]any{"action_index": 1, "max_targets": 1, "reason": "the CAB agreed to automatic KEV deployments"}

	if rec := az.sendJSON(t, http.MethodPost, path, "token-a", body); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "author") {
		t.Fatalf("the author pre-authorised: %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, path, "token-a-approver", body); rec.Code != http.StatusForbidden {
		t.Fatalf("an analyst pre-authorised: %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, path, "token-a-owner",
		map[string]any{"action_index": 0, "max_targets": 1, "reason": "the CAB agreed to automatic KEV deployments"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("an R0 action pre-authorised: %d %s", rec.Code, rec.Body)
	}
	rec = az.sendJSON(t, http.MethodPost, path, "token-a-owner", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner = %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, path, "token-a-owner", body); rec.Code != http.StatusConflict {
		t.Fatalf("twice = %d", rec.Code)
	}
	if len(az.auditActions(t, az.tenantA.ID, "workflow.preauthorise")) != 1 {
		t.Error("the pre-authorisation was not audited")
	}
	// The dry run now shows the R3 step as pre-authorised.
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/dry-run", "token-a",
		map[string]any{"fields": map[string]any{"package_id": "KB1"}})
	steps, _ := decode(t, rec.Body)["steps"].([]any)
	if len(steps) != 2 || steps[1].(map[string]any)["gate"] != "preauthorised" {
		t.Errorf("steps %v", steps)
	}
}

// A workflow could be created but never deleted.
func TestDeletingAWorkflow(t *testing.T) {
	az := newAuthzFixture(t)
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", tagWorkflow("Tag card data"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := workflowFrom(t, decode(t, rec.Body))["id"].(string)

	if rec := az.do(t, http.MethodDelete, "/api/v1/workflows/"+id, "token-a-approver"); rec.Code != http.StatusForbidden {
		t.Errorf("an analyst deleted a workflow: %d", rec.Code)
	}
	if rec := az.do(t, http.MethodDelete, "/api/v1/workflows/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B delete = %d", rec.Code)
	}
	if rec := az.do(t, http.MethodDelete, "/api/v1/workflows/"+id, "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/workflows/"+id, "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("a deleted workflow reads: %d", rec.Code)
	}
	rows := az.auditActions(t, az.tenantA.ID, "workflow.delete")
	if len(rows) != 1 {
		t.Fatalf("%d workflow.delete audit rows", len(rows))
	}
	// The name is free again.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", tagWorkflow("Tag card data")); rec.Code != http.StatusCreated {
		t.Errorf("re-create = %d %s", rec.Code, rec.Body)
	}
}

// Deleting needs what editing needs: the permission each action needs.
func TestDeletingAWorkflowNeedsTheRightToItsActions(t *testing.T) {
	az := newAuthzFixture(t)
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a-owner", isolateWorkflow("Contain", "Release from Devices; the SOC lead owns it."))
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner = %d %s", rec.Code, rec.Body)
	}
	id := workflowFrom(t, decode(t, rec.Body))["id"].(string)
	if rec := az.do(t, http.MethodDelete, "/api/v1/workflows/"+id, "token-a"); rec.Code != http.StatusForbidden {
		t.Errorf("admin without device.isolate deleted it: %d", rec.Code)
	}
	if rec := az.do(t, http.MethodDelete, "/api/v1/workflows/"+id, "token-a-owner"); rec.Code != http.StatusNoContent {
		t.Errorf("owner delete = %d %s", rec.Code, rec.Body)
	}
}

// A run still in flight keeps its workflow.
func TestAWorkflowWithARunInProgressIsNotDeleted(t *testing.T) {
	az := newAuthzFixture(t)
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows", "token-a", patchWorkflow("KEV patching"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := workflowFrom(t, decode(t, rec.Body))["id"].(string)
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/workflows/"+id+"/run", "token-a",
		map[string]any{"fields": map[string]any{"package_id": "KB5034441"}}); rec.Code != http.StatusAccepted {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	rec = az.do(t, http.MethodDelete, "/api/v1/workflows/"+id, "token-a")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "run in progress") {
		t.Fatalf("delete with a queued run = %d %s", rec.Code, rec.Body)
	}
	if len(az.auditActions(t, az.tenantA.ID, "workflow.delete")) != 0 {
		t.Error("a refused delete was audited as done")
	}
}
