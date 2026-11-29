package api_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The script library through the HTTP surface. Principals from
// newAuthzFixture: token-a is an admin, token-a-owner an owner,
// token-a-approver an analyst; token-a-auditor reads.

const scriptReason = "checking disk space before the quarter close"

func scriptsOn(az *authzFixture) {
	az.server.SetScriptCapability(func(context.Context, uuid.UUID) (bool, error) { return true, nil })
}

func createScript(t *testing.T, az *authzFixture, body map[string]any) (map[string]any, int) {
	t.Helper()
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts", "token-a", body)
	return decode(t, rec.Body), rec.Code
}

func scriptID(t *testing.T, body map[string]any) string {
	t.Helper()
	sc, _ := body["script"].(map[string]any)
	id, _ := sc["id"].(string)
	if id == "" {
		t.Fatalf("no script in %v", body)
	}
	return id
}

// deviceAnswers plays the agent: opens the job queued for the device under
// the pinned key, as the agent does, completes the command and records the
// result the way the agent listener does.
func deviceAnswers(t *testing.T, az *authzFixture, device uuid.UUID, answer func(job protocol.ScriptJob) protocol.ScriptResult) protocol.ScriptJob {
	t.Helper()
	ctx := context.Background()
	cmds, err := az.env.DB.PendingCommands(ctx, az.tenantA.ID, device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var cmd *store.Command
	for i := range cmds {
		if cmds[i].Kind == protocol.CommandKindScript {
			cmd = &cmds[i]
		}
	}
	if cmd == nil {
		t.Fatalf("no script command queued for %s", device)
	}
	key, err := bundle.New(az.env.DB, az.sealer, time.Now).EnsureSigningKey(ctx, az.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	var signed protocol.SignedScriptJob
	if err := json.Unmarshal(cmd.Payload, &signed); err != nil {
		t.Fatal(err)
	}
	job, err := signed.Open(ed25519.PublicKey(key.PublicKey), device.String(), time.Now())
	if err != nil {
		t.Fatalf("the device would refuse its job: %v", err)
	}
	if _, err := signed.Open(ed25519.PublicKey(key.PublicKey), uuid.NewString(), time.Now()); err == nil {
		t.Fatal("another device would accept this job")
	}
	res, _ := json.Marshal(answer(job))
	if err := az.env.DB.CompleteCommand(ctx, az.tenantA.ID, device, cmd.ID, res, ""); err != nil {
		t.Fatal(err)
	}
	runID, err := scripts.RecordCommandResult(ctx, az.env.DB, az.tenantA.ID, device, cmd.ID, protocol.CommandResult{Result: res})
	if err != nil || runID == uuid.Nil {
		t.Fatalf("record result: %v %v", runID, err)
	}
	// The output lives on the run target, not on the command row.
	if got, _ := az.env.DB.GetCommand(ctx, az.tenantA.ID, cmd.ID); len(got.Result) != 0 {
		t.Errorf("command row kept the output: %s", got.Result)
	}
	return job
}

func TestTheLibraryRefusesSurveillanceAndUnderstatedTiers(t *testing.T) {
	az := newAuthzFixture(t)

	body, code := createScript(t, az, map[string]any{
		"name": "Desktop capture", "shell": "powershell", "tier": "high",
		"body": "$g.CopyFromScreen(0, 0, 0, 0, $size)",
	})
	if code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "not people") || body["lint"] == nil {
		t.Errorf("surveillance script = %d %v", code, body)
	}
	body, code = createScript(t, az, map[string]any{
		"name": "Tidy temp", "shell": "bash", "tier": "read_only", "body": "rm -rf /tmp/old",
	})
	if code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "high tier") {
		t.Errorf("understated tier = %d %v", code, body)
	}
	// An analyst may not write scripts; the auditor reads, and writes nothing.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts", "token-a-approver",
		map[string]any{"template_key": "disk-space-windows"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst create = %d", rec.Code)
	}
	if _, code = createScript(t, az, map[string]any{"template_key": "disk-space-windows"}); code != http.StatusCreated {
		t.Fatalf("add starter = %d", code)
	}
	rec := az.do(t, http.MethodGet, "/api/v1/scripts", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor list = %d", rec.Code)
	}
	list := decode(t, rec.Body)
	if n := len(list["scripts"].([]any)); n != 1 {
		t.Errorf("library has %d scripts", n)
	}
	if rules := list["rules"].([]any); !strings.Contains(rules[0].(string), "not people") {
		t.Errorf("rules = %v", rules)
	}
	// The scripts switch is wired to the owner-only itops capability, so a
	// fresh tenant reads enabled=false but wired=true (the check is live and
	// the owner has simply not switched it on yet).
	if capab := list["capability"].(map[string]any); capab["name"] != "script.run" || capab["enabled"] != false || capab["wired"] != true {
		t.Errorf("capability = %v", capab)
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/scripts", "token-b"); rec.Code != http.StatusOK ||
		len(decode(t, rec.Body)["scripts"].([]any)) != 0 {
		t.Errorf("tenant B sees tenant A's library")
	}
	if rec := az.do(t, http.MethodGet, "/api/v1/scripts/templates", "token-a"); rec.Code != http.StatusOK {
		t.Errorf("templates = %d", rec.Code)
	}
}

func TestEditingKeepsEveryVersionAndRefusesAStaleBase(t *testing.T) {
	az := newAuthzFixture(t)
	body, code := createScript(t, az, map[string]any{"template_key": "disk-space-unix"})
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, body)
	}
	id := scriptID(t, body)
	edit := map[string]any{"base_version": 1, "name": "Disk space", "shell": "bash", "tier": "read_only",
		"body": "df -hP", "timeout_seconds": 30, "note": "shorter"}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/versions", "token-a", edit); rec.Code != http.StatusOK {
		t.Fatalf("revise = %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/versions", "token-a", edit); rec.Code != http.StatusConflict {
		t.Errorf("stale revise = %d", rec.Code)
	}
	rec := az.do(t, http.MethodGet, "/api/v1/scripts/"+id, "token-a")
	got := decode(t, rec.Body)
	if n := len(got["versions"].([]any)); n != 2 || got["script"].(map[string]any)["current_version"].(float64) != 2 {
		t.Errorf("versions = %d, script = %v", n, got["script"])
	}
}

func TestAnArchivedScriptCanBeRestoredUnlessItsNameIsTaken(t *testing.T) {
	az := newAuthzFixture(t)
	body, code := createScript(t, az, map[string]any{"template_key": "disk-space-unix"})
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, body)
	}
	first := scriptID(t, body)
	if rec := az.do(t, http.MethodPost, "/api/v1/scripts/"+first+"/archive", "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("archive = %d %s", rec.Code, rec.Body)
	}
	if rec := az.do(t, http.MethodPost, "/api/v1/scripts/"+first+"/restore", "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor restore = %d, want 403", rec.Code)
	}
	// A live script with the same name blocks the restore.
	body, code = createScript(t, az, map[string]any{"template_key": "disk-space-unix"})
	if code != http.StatusCreated {
		t.Fatalf("second create = %d %v", code, body)
	}
	second := scriptID(t, body)
	if rec := az.do(t, http.MethodPost, "/api/v1/scripts/"+first+"/restore", "token-a"); rec.Code != http.StatusConflict {
		t.Errorf("restore over a live name = %d %s, want 409", rec.Code, rec.Body)
	}
	if rec := az.do(t, http.MethodPost, "/api/v1/scripts/"+second+"/archive", "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("archive second = %d", rec.Code)
	}
	if rec := az.do(t, http.MethodPost, "/api/v1/scripts/"+first+"/restore", "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("restore = %d %s", rec.Code, rec.Body)
	}
	if rec := az.do(t, http.MethodPost, "/api/v1/scripts/"+first+"/restore", "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("restore of a live script = %d, want 404", rec.Code)
	}
	rec := az.do(t, http.MethodGet, "/api/v1/scripts/"+first, "token-a")
	got := decode(t, rec.Body)
	if sc := got["script"].(map[string]any); sc["archived_at"] != nil {
		t.Errorf("restored script still archived: %v", sc["archived_at"])
	}
}

func TestRunningNeedsTheCapabilityAndIsSignedForEachDevice(t *testing.T) {
	az := newAuthzFixture(t)
	body, _ := createScript(t, az, map[string]any{"template_key": "disk-space-windows"})
	id := scriptID(t, body)
	device := az.firstDevice(t)
	run := map[string]any{"device_ids": []string{device.String()}, "reason": scriptReason}

	// The workspace switch is not wired: nothing runs.
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a", run)
	if rec.Code != http.StatusForbidden || decode(t, rec.Body)["code"] != "capability_off" {
		t.Fatalf("run with the capability off = %d", rec.Code)
	}
	scriptsOn(az)
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"device_ids": []string{device.String()}, "reason": "short"}); rec.Code != http.StatusBadRequest {
		t.Errorf("short reason = %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a-approver", run); rec.Code != http.StatusForbidden {
		t.Errorf("analyst run = %d", rec.Code)
	}
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a", run)
	if rec.Code != http.StatusCreated {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	out := decode(t, rec.Body)
	runID := out["run"].(map[string]any)["id"].(string)
	if s := out["summary"].(map[string]any); s["pending"].(float64) != 1 || s["done"] != false {
		t.Errorf("summary = %v", s)
	}

	job := deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Script: &protocol.ScriptStep{ExitCode: 0, Stdout: "C: 40 GB free"}}
	})
	if job.Mode != protocol.ScriptModeRun || job.Shell != protocol.ShellPowerShell || job.AllowUserInstall {
		t.Errorf("job = %+v", job)
	}

	rec = az.do(t, http.MethodGet, "/api/v1/script-runs/"+runID, "token-a-auditor")
	got := decode(t, rec.Body)
	targets := got["targets"].([]any)
	if len(targets) != 1 || targets[0].(map[string]any)["outcome"] != "ok" ||
		!strings.Contains(mustJSON(t, targets[0]), "40 GB free") {
		t.Errorf("targets = %v", targets)
	}
	if s := got["summary"].(map[string]any); s["succeeded"].(float64) != 1 || s["done"] != true {
		t.Errorf("summary = %v", s)
	}
	rec = az.do(t, http.MethodGet, "/api/v1/devices/"+device.String()+"/script-runs", "token-a")
	if runs := decode(t, rec.Body)["runs"].([]any); len(runs) != 1 || runs[0].(map[string]any)["target"] == nil {
		t.Errorf("device runs = %v", runs)
	}

	audit := az.auditActions(t, az.tenantA.ID, "script.run")
	if len(audit) != 1 {
		t.Fatalf("script.run audit rows = %d", len(audit))
	}
	detail := mustJSON(t, audit[0].Detail)
	for _, want := range []string{scriptReason, device.String(), `"tier":"read_only"`, `"devices":1`} {
		if !strings.Contains(detail, want) {
			t.Errorf("audit detail %s lacks %s", detail, want)
		}
	}
	// The result is audited too, without the output.
	results := az.auditActions(t, az.tenantA.ID, "script.result")
	if len(results) != 1 {
		t.Fatalf("script.result audit rows = %d", len(results))
	}
	if d := mustJSON(t, results[0].Detail); !strings.Contains(d, `"outcome":"ok"`) || strings.Contains(d, "40 GB") {
		t.Errorf("result audit = %s", d)
	}
}

func TestADryRunSendsDetectAloneAndCountsWhatWouldBeFixed(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	body, code := createScript(t, az, map[string]any{"template_key": "print-spooler-restart"})
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, body)
	}
	id := scriptID(t, body)
	device := az.firstDevice(t)

	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"mode": "dry_run", "device_ids": []string{device.String()}, "reason": "how many spoolers are down"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("dry run = %d %s", rec.Code, rec.Body)
	}
	runID := decode(t, rec.Body)["run"].(map[string]any)["id"].(string)
	job := deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Detect: &protocol.ScriptStep{ExitCode: 1}}
	})
	if job.Mode != protocol.ScriptModeDryRun || job.FixBody != "" {
		t.Fatalf("dry-run job carries a fix: %+v", job)
	}
	rec = az.do(t, http.MethodGet, "/api/v1/script-runs/"+runID, "token-a")
	if s := decode(t, rec.Body)["summary"].(map[string]any); s["would_fix"].(float64) != 1 || s["fixed"].(float64) != 0 {
		t.Errorf("dry-run summary = %v", s)
	}
	if n := len(az.auditActions(t, az.tenantA.ID, "script.dry_run")); n != 1 {
		t.Errorf("script.dry_run audit rows = %d", n)
	}

	// The real run carries the fix, and a device that fixed itself counts.
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"device_ids": []string{device.String()}, "reason": "restart the stuck spoolers"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("detect/fix run = %d %s", rec.Code, rec.Body)
	}
	runID = decode(t, rec.Body)["run"].(map[string]any)["id"].(string)
	job = deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Detect: &protocol.ScriptStep{ExitCode: 1}, Fix: &protocol.ScriptStep{ExitCode: 0}}
	})
	if job.Mode != protocol.ScriptModeDetectFix || job.FixBody == "" {
		t.Fatalf("detect/fix job = %+v", job)
	}
	rec = az.do(t, http.MethodGet, "/api/v1/script-runs/"+runID, "token-a")
	if s := decode(t, rec.Body)["summary"].(map[string]any); s["fixed"].(float64) != 1 {
		t.Errorf("detect/fix summary = %v", s)
	}
	// A single script has no dry run.
	body, _ = createScript(t, az, map[string]any{"template_key": "disk-space-windows"})
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+scriptID(t, body)+"/runs", "token-a",
		map[string]any{"mode": "dry_run", "device_ids": []string{device.String()}, "reason": scriptReason}); rec.Code != http.StatusBadRequest {
		t.Errorf("dry run of a single script = %d", rec.Code)
	}
}

func TestAHighTierScriptWaitsForASecondPerson(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	body, code := createScript(t, az, map[string]any{
		"name": "Clear the old installer cache", "shell": "powershell", "tier": "high",
		"body": "Remove-Item -Recurse -Force C:\\ProgramData\\OldInstallers",
	})
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, body)
	}
	id := scriptID(t, body)
	device := az.firstDevice(t)
	reason := "the old installers fill the system drive"

	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"device_ids": []string{device.String()}, "reason": reason})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("high-tier run = %d %s", rec.Code, rec.Body)
	}
	approval := decode(t, rec.Body)["approval_id"].(string)
	if runs, _ := az.env.DB.ListScriptRuns(context.Background(), az.tenantA.ID, store.ScriptRunFilter{}); len(runs) != 0 {
		t.Fatalf("a high-tier run started before approval")
	}
	// Not by the one who asked; not by someone who could not run it.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("self-approval = %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a-approver", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst approval = %d", rec.Code)
	}
	// And never by switching the gate off.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/change-approvals/settings", "token-a-owner",
		map[string]any{"action": "script.run.high", "mode": "direct"}); rec.Code != http.StatusBadRequest {
		t.Errorf("set script.run.high direct = %d", rec.Code)
	}
	// Approving runs the script, so it owes the step-up the request did: an
	// owner signed in with no fresh factor is refused and nothing runs.
	plain := az.sessionFor(t, az.owner(t))
	if rec := az.idReq(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", plain,
		map[string]any{"note": "checked the path"}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("approval without step-up = %d %s, want 403 step_up_required", rec.Code, rec.Body)
	}
	if runs, _ := az.env.DB.ListScriptRuns(context.Background(), az.tenantA.ID, store.ScriptRunFilter{}); len(runs) != 0 {
		t.Fatalf("a refused approval started %d runs", len(runs))
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a-owner",
		map[string]any{"note": "checked the path"}); rec.Code != http.StatusOK {
		t.Fatalf("owner approval = %d %s", rec.Code, rec.Body)
	}
	runs, err := az.env.DB.ListScriptRuns(context.Background(), az.tenantA.ID, store.ScriptRunFilter{})
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs after approval = %d %v", len(runs), err)
	}
	r := runs[0]
	if r.Tier != "high" || r.ApprovedByEmail != "owner@alpha.example" || r.RequestedByEmail != "admin@alpha.example" ||
		r.ChangeApprovalID == nil || r.ChangeApprovalID.String() != approval || r.Reason != reason {
		t.Errorf("run = %+v", r)
	}
	deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Script: &protocol.ScriptStep{ExitCode: 0}}
	})
}

func TestAnEditAfterTheRequestStopsTheApprovedRun(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	body, _ := createScript(t, az, map[string]any{
		"name": "Remove a stale folder", "shell": "powershell", "tier": "high",
		"body": "Remove-Item -Recurse C:\\Stale",
	})
	id := scriptID(t, body)
	device := az.firstDevice(t)
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"device_ids": []string{device.String()}, "reason": "the stale folder breaks backups"})
	approval := decode(t, rec.Body)["approval_id"].(string)
	// The current version changes, but the approval names version 1 and its
	// digest, so approving still runs exactly version 1.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/versions", "token-a", map[string]any{
		"base_version": 1, "name": "Remove a stale folder", "shell": "powershell", "tier": "high",
		"body": "Remove-Item -Recurse C:\\Everything",
	}); rec.Code != http.StatusOK {
		t.Fatalf("revise = %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/change-approvals/"+approval+"/approve", "token-a-owner", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	job := deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Script: &protocol.ScriptStep{ExitCode: 0}}
	})
	if job.Version != 1 || !strings.Contains(job.Body, "Stale") {
		t.Errorf("approved version 1, ran %d: %s", job.Version, job.Body)
	}
}

func TestPerUserInstallsAreSkippedUnlessTheOwnerAllowsThem(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	device := az.firstDevice(t)
	conn := az.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(), `update devices set health_user_mode = true where id = $1`, device); err != nil {
		t.Fatal(err)
	}
	body, _ := createScript(t, az, map[string]any{"template_key": "disk-space-windows"})
	id := scriptID(t, body)
	run := map[string]any{"device_ids": []string{device.String()}, "reason": scriptReason}

	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a", run)
	if rec.Code != http.StatusCreated {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	if s := decode(t, rec.Body)["summary"].(map[string]any); s["skipped"].(float64) != 1 || s["pending"].(float64) != 0 {
		t.Errorf("summary = %v", s)
	}
	if cmds, _ := az.env.DB.PendingCommands(context.Background(), az.tenantA.ID, device, time.Time{}); len(cmds) != 0 {
		t.Errorf("a per-user install was sent a script")
	}

	// Only the owner changes it.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/scripts/settings", "token-a", map[string]any{"allow_user_installs": true}); rec.Code != http.StatusForbidden {
		t.Errorf("admin settings = %d", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/scripts/settings", "token-a-owner", map[string]any{"allow_user_installs": true}); rec.Code != http.StatusOK {
		t.Fatalf("owner settings = %d %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a", run); rec.Code != http.StatusCreated {
		t.Fatalf("run = %d", rec.Code)
	}
	job := deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Script: &protocol.ScriptStep{ExitCode: 0}}
	})
	if !job.AllowUserInstall {
		t.Error("the job does not carry the workspace's permission")
	}
}

func TestOutputIsClearedAfterTheRetentionAndUnansweredJobsExpire(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	ctx := context.Background()
	body, _ := createScript(t, az, map[string]any{"template_key": "disk-space-windows"})
	id := scriptID(t, body)
	device := az.firstDevice(t)
	run := map[string]any{"device_ids": []string{device.String()}, "reason": scriptReason}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a", run); rec.Code != http.StatusCreated {
		t.Fatal(rec.Code)
	}
	deviceAnswers(t, az, device, func(j protocol.ScriptJob) protocol.ScriptResult {
		return protocol.ScriptResult{RunID: j.RunID, Mode: j.Mode, Script: &protocol.ScriptStep{ExitCode: 0, Stdout: "kept for a while"}}
	})
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a", run)
	pendingRun := decode(t, rec.Body)["run"].(map[string]any)["id"].(string)

	// Nothing is due yet.
	if exp, purged, err := scripts.Sweep(ctx, az.env.DB, time.Now()); err != nil || exp != 0 || purged != 0 {
		t.Fatalf("early sweep = %d %d %v", exp, purged, err)
	}
	// Past the default 30 days and the 24-hour job lifetime.
	exp, purged, err := scripts.Sweep(ctx, az.env.DB, time.Now().Add(31*24*time.Hour))
	if err != nil || exp < 1 || purged < 1 { // the sweep spans every tenant in the shared test database
		t.Fatalf("sweep = %d expired, %d purged, %v", exp, purged, err)
	}
	runs, _ := az.env.DB.ListScriptRuns(ctx, az.tenantA.ID, store.ScriptRunFilter{})
	for _, r := range runs {
		targets, _ := az.env.DB.ScriptRunTargets(ctx, az.tenantA.ID, r.ID, nil)
		tg := targets[0]
		if r.ID.String() == pendingRun {
			if tg.Outcome != store.ScriptOutcomeExpired {
				t.Errorf("unanswered target = %s", tg.Outcome)
			}
			continue
		}
		if tg.Result != nil || tg.OutputPurgedAt == nil || tg.Outcome != store.ScriptOutcomeOK || tg.ExitCode == nil {
			t.Errorf("purged target = %+v", tg)
		}
	}
	// The expired job is no longer handed to the device.
	if cmds, _ := az.env.DB.PendingCommands(ctx, az.tenantA.ID, device, time.Time{}); len(cmds) != 0 {
		t.Errorf("expired job still pending: %d", len(cmds))
	}
}
