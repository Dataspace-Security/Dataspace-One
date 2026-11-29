package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tamper"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// gaps-p8: GC5 (agent security detail) and GC6 (approval policy breadth).
// Principals from newAuthzFixture: token-a admin, token-a-owner owner,
// token-a-auditor auditor, token-a-analyst analyst, token-b another tenant.

// auditBeforeAfter reads the newest entry of an action: its before and after.
func auditBeforeAfter(t *testing.T, f *fixture, action string) (before, after map[string]any) {
	t.Helper()
	var b, a *string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select before_state, after_state from audit_log
		where tenant_id = $1 and action = $2 order by seq desc limit 1`,
		f.tenantA.ID, action).Scan(&b, &a); err != nil {
		t.Fatalf("read %s audit row: %v", action, err)
	}
	if b == nil || a == nil {
		t.Fatalf("%s audit row has no before/after", action)
	}
	_ = json.Unmarshal([]byte(*b), &before)
	_ = json.Unmarshal([]byte(*a), &after)
	return before, after
}

func approve(t *testing.T, f *fixture, id, token string) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", token, map[string]any{"note": "checked"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve %s as %s: %d %s", id, token, rec.Code, rec.Body)
	}
}

func approvalID(t *testing.T, rec interface {
	Result() *http.Response
}, body []byte) string {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode 202: %v", err)
	}
	id, _ := out["approval_id"].(string)
	if id == "" {
		t.Fatalf("no approval_id in %s", body)
	}
	return id
}

/* --- GC5 ------------------------------------------------------------------ */

func TestAgentSecurityDetailIsReadByAdminsAndAuditorsOnly(t *testing.T) {
	az := newAuthzFixture(t)
	for _, tc := range []struct {
		token string
		want  int
	}{
		{"token-a", http.StatusOK}, {"token-a-auditor", http.StatusOK},
		{"token-a-owner", http.StatusOK}, {"token-a-analyst", http.StatusForbidden},
	} {
		if rec := az.do(t, http.MethodGet, "/api/v1/security/agent/detail", tc.token); rec.Code != tc.want {
			t.Errorf("detail as %s = %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
	body := decode(t, az.do(t, http.MethodGet, "/api/v1/security/agent/detail", "token-a").Body)
	certs := body["certificates"].(map[string]any)
	if certs["devices"].(float64) != 1 {
		t.Errorf("devices = %v, want 1 (the tenant's own; never the other tenant's)", certs["devices"])
	}
	if body["device_cert_validity_days"].(float64) != 30 {
		t.Errorf("validity = %v, want the pki's 30 days", body["device_cert_validity_days"])
	}
	if body["policy"].(map[string]any)["update_mode"] != "automatic" {
		t.Errorf("default update mode = %v", body["policy"])
	}
}

func TestHoldAtPilotStopsEveryAgentUpdateWideningUntilResumed(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	ctx := t.Context()

	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-analyst",
		map[string]any{"update_mode": "hold_at_pilot"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst hold = %d, want 403", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-auditor",
		map[string]any{"update_mode": "hold_at_pilot"}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor hold = %d, want 403", rec.Code)
	}
	rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a",
		map[string]any{"update_mode": "hold_at_pilot", "reason": "waiting on the vendor"})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin hold = %d %s", rec.Code, rec.Body)
	}
	before, after := auditBeforeAfter(t, f, "agent.security_policy")
	if before["update_mode"] != "automatic" || after["update_mode"] != "hold_at_pilot" {
		t.Errorf("audit before/after = %v → %v", before, after)
	}

	u, err := f.env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
		TenantID: f.tenantA.ID, Version: "2.14.0", Ring: store.RingInternal, AutoPromote: true,
		Descriptor: []byte("{}"), Signature: []byte("sig"), Seq: 1,
	}, nil)
	if err != nil {
		t.Fatalf("create update: %v", err)
	}
	if _, err := f.env.DB.AdvanceAgentUpdate(ctx, f.tenantA.ID, u.ID, store.RingInternal, time.Now()); !errors.Is(err, store.ErrAgentUpdateHeld) {
		t.Fatalf("advance while held = %v, want ErrAgentUpdateHeld", err)
	}

	// Tenant B is not held by tenant A's choice.
	ub, err := f.env.DB.CreateAgentUpdate(ctx, store.AgentUpdateRollout{
		TenantID: f.tenantB.ID, Version: "2.14.0", Ring: store.RingInternal, AutoPromote: true,
		Descriptor: []byte("{}"), Signature: []byte("sig"), Seq: 1,
	}, nil)
	if err != nil {
		t.Fatalf("create update B: %v", err)
	}
	if _, err := f.env.DB.AdvanceAgentUpdate(ctx, f.tenantB.ID, ub.ID, store.RingInternal, time.Now()); err != nil {
		t.Fatalf("tenant B advance = %v, want it free", err)
	}

	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a",
		map[string]any{"update_mode": "automatic"}); rec.Code != http.StatusOK {
		t.Fatalf("resume = %d %s", rec.Code, rec.Body)
	}
	if ring, err := f.env.DB.AdvanceAgentUpdate(ctx, f.tenantA.ID, u.ID, store.RingInternal, time.Now()); err != nil || ring != store.RingCanary {
		t.Fatalf("advance after resume = %d, %v", ring, err)
	}
}

func rotate(t *testing.T, az *authzFixture, scope string) map[string]any {
	t.Helper()
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/security/agent/rotate", "token-a-owner",
		map[string]any{"scope": scope, "reason": "quarterly rotation"})
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate %q = %d %s", scope, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func TestCodesAndCertificatesRotateSeparately(t *testing.T) {
	az := newAuthzFixture(t)

	// Nothing to rotate certificates on yet: the first rotation is a full one.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/security/agent/rotate", "token-a-owner",
		map[string]any{"scope": "certificates"}); rec.Code != http.StatusConflict {
		t.Fatalf("certificates first = %d, want 409: %s", rec.Code, rec.Body)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/security/agent/rotate", "token-a-owner",
		map[string]any{"scope": "everything"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown scope = %d, want 400", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/security/agent/rotate", "token-a",
		map[string]any{"scope": "codes"}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin rotate = %d, want 403 (owner only)", rec.Code)
	}

	all := rotate(t, az, "all")
	gen := all["code_generation"].(float64)
	certsAt := all["certs_rotated_at"]

	time.Sleep(5 * time.Millisecond)
	certs := rotate(t, az, "certificates")
	if certs["code_generation"].(float64) != gen {
		t.Errorf("certificate rotation moved the code generation %v → %v", gen, certs["code_generation"])
	}
	if certs["certs_rotated_at"] == certsAt {
		t.Error("certificate rotation did not move certs_rotated_at")
	}

	codes := rotate(t, az, "codes")
	if codes["code_generation"].(float64) != gen+1 {
		t.Errorf("code rotation generation = %v, want %v", codes["code_generation"], gen+1)
	}
	if codes["certs_rotated_at"] != certs["certs_rotated_at"] {
		t.Error("code rotation moved the certificate clock")
	}
	if got := az.lastAuditDetail(t, "agent.secrets.rotate")["scope"]; got != "codes" {
		t.Errorf("audit scope = %v, want codes", got)
	}
}

func TestRotationScheduleIsTheOwnersAndWaitsForASecondPersonWhenRequired(t *testing.T) {
	az := newAuthzFixture(t)
	on := map[string]any{"auto_rotate": true, "rotate_every_days": 90, "reason": "rotate every quarter"}
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a", on); rec.Code != http.StatusForbidden {
		t.Fatalf("admin schedule = %d, want 403", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner",
		map[string]any{"auto_rotate": true, "rotate_every_days": 45}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad interval = %d, want 400", rec.Code)
	}

	setChangeMode(t, az.fixture, store.ChangeActionAgentSecretsRotate, store.ChangeModeTwoPerson)
	rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner", on)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("gated schedule = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	body := decode(t, az.do(t, http.MethodGet, "/api/v1/security/agent/detail", "token-a").Body)
	if body["policy"].(map[string]any)["auto_rotate"] == true {
		t.Fatal("the schedule turned on before anyone approved it")
	}
	approve(t, az.fixture, id, "token-a")
	body = decode(t, az.do(t, http.MethodGet, "/api/v1/security/agent/detail", "token-a").Body)
	pol := body["policy"].(map[string]any)
	if pol["auto_rotate"] != true || pol["rotate_every_days"].(float64) != 90 {
		t.Fatalf("after approval policy = %v", pol)
	}
	if body["next_auto_rotation"] == nil {
		t.Error("no next_auto_rotation with the schedule on")
	}
}

// gaps security H1: the second-person rule on the rotation schedule used to
// be skipped when the same request also set update_mode.
func TestRotationScheduleGateHoldsWhateverElseTheRequestCarries(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, store.ChangeActionAgentSecretsRotate, store.ChangeModeTwoPerson)
	policy := func() map[string]any {
		return decode(t, az.do(t, http.MethodGet, "/api/v1/security/agent/detail", "token-a").Body)["policy"].(map[string]any)
	}

	mixed := map[string]any{"auto_rotate": true, "rotate_every_days": 90, "update_mode": "hold_at_pilot",
		"reason": "rotate every quarter"}
	rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner", mixed)
	if rec.Code == http.StatusOK {
		t.Fatalf("schedule with update_mode skipped the second person: %s", rec.Body)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("schedule with update_mode = %d %s, want 400", rec.Code, rec.Body)
	}
	if pol := policy(); pol["auto_rotate"] == true || pol["update_mode"] != "automatic" {
		t.Fatalf("a refused request changed the policy: %v", pol)
	}

	// Each part on its own: the update mode applies at once, the schedule
	// still waits for a second person.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner",
		map[string]any{"update_mode": "hold_at_pilot"}); rec.Code != http.StatusOK {
		t.Fatalf("update mode alone = %d %s", rec.Code, rec.Body)
	}
	delete(mixed, "update_mode")
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner", mixed); rec.Code != http.StatusAccepted {
		t.Fatalf("schedule alone = %d %s, want 202", rec.Code, rec.Body)
	}
	if pol := policy(); pol["auto_rotate"] == true {
		t.Fatalf("the schedule turned on before anyone approved it: %v", pol)
	}

	// With the gate off, the mixed request is still one change.
	if rec := az.sendJSONWith(t, http.MethodPut, changeBackend+"/settings", "token-a-owner",
		map[string]any{"action": store.ChangeActionAgentSecretsRotate, "mode": store.ChangeModeDirect}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("switch the gate off = %d %s", rec.Code, rec.Body)
	}
	mixed["update_mode"] = "automatic"
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner", mixed); rec.Code != http.StatusOK {
		t.Fatalf("ungated mixed request = %d %s", rec.Code, rec.Body)
	}
	if pol := policy(); pol["auto_rotate"] != true || pol["update_mode"] != "automatic" {
		t.Fatalf("ungated mixed request left %v", pol)
	}
}

func TestScheduledRotationRunsWhenDueAndIsAudited(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner",
		map[string]any{"auto_rotate": true, "rotate_every_days": 30}); rec.Code != http.StatusOK {
		t.Fatalf("schedule = %d %s", rec.Code, rec.Body)
	}
	svc := tamper.New(f.env.DB, f.sealer, bundle.New(f.env.DB, f.sealer, time.Now), nil, nil)

	done, err := svc.AutoRotateOnce(t.Context(), time.Now())
	if err != nil || len(done) != 0 {
		t.Fatalf("not yet due: rotated %v, %v", done, err)
	}
	done, err = svc.AutoRotateOnce(t.Context(), time.Now().Add(31*24*time.Hour))
	if err != nil || len(done) != 1 || done[0] != f.tenantA.ID {
		t.Fatalf("due: rotated %v, %v; want tenant A only", done, err)
	}
	if d := f.lastAuditDetail(t, "agent.secrets.rotate"); d["scheduled"] != true {
		t.Errorf("scheduled rotation audit = %v", d)
	}
	done, _ = svc.AutoRotateOnce(t.Context(), time.Now().Add(31*24*time.Hour))
	if len(done) != 0 {
		t.Errorf("rotated again straight after: %v", done)
	}
}

// M3: replicas starting together each run a pass at once. Racing passes
// rotate once per cycle, so previous_key_sealed still holds the key the
// offline devices know.
func TestRacingScheduledRotationsRotateOnce(t *testing.T) {
	az := newAuthzFixture(t)
	f := az.fixture
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/security/agent/policy", "token-a-owner",
		map[string]any{"auto_rotate": true, "rotate_every_days": 30}); rec.Code != http.StatusOK {
		t.Fatalf("schedule = %d %s", rec.Code, rec.Body)
	}
	before, err := f.env.DB.GetAgentSecurity(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(31 * 24 * time.Hour)
	const replicas = 6
	var wg sync.WaitGroup
	total := make(chan int, replicas)
	start := make(chan struct{})
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc := tamper.New(f.env.DB, f.sealer, bundle.New(f.env.DB, f.sealer, time.Now), nil, nil)
			<-start
			done, err := svc.AutoRotateOnce(t.Context(), at)
			if err != nil {
				t.Error(err)
			}
			total <- len(done)
		}()
	}
	close(start)
	wg.Wait()
	close(total)
	n := 0
	for d := range total {
		n += d
	}
	if n != 1 {
		t.Fatalf("%d rotations from %d racing passes, want 1", n, replicas)
	}
	after, err := f.env.DB.GetAgentSecurity(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.CodeGeneration != before.CodeGeneration+1 {
		t.Errorf("code generation %d -> %d, want +1", before.CodeGeneration, after.CodeGeneration)
	}
}

/* --- GC6 ------------------------------------------------------------------ */

func TestApprovalExpiryIsTheWorkspacesChoice(t *testing.T) {
	az := newAuthzFixture(t)
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a-auditor",
		map[string]any{"expiry_hours": 72}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor = %d, want 403", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a",
		map[string]any{"expiry_hours": 48}); rec.Code != http.StatusBadRequest {
		t.Fatalf("48 h = %d, want 400", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a",
		map[string]any{"expiry_hours": 72}); rec.Code != http.StatusOK {
		t.Fatalf("admin 72 h = %d %s", rec.Code, rec.Body)
	}
	before, after := auditBeforeAfter(t, az.fixture, "change_approval.policy")
	if before["expiry_hours"].(float64) != 24 || after["expiry_hours"].(float64) != 72 {
		t.Errorf("audit before/after = %v → %v", before, after)
	}
	if rec := az.do(t, http.MethodGet, changeBackend+"/policy", "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor read = %d", rec.Code)
	}
	if b := decode(t, az.do(t, http.MethodGet, changeBackend+"/policy", "token-b").Body); b["policy"].(map[string]any)["expiry_hours"].(float64) != 24 {
		t.Errorf("tenant B saw tenant A's expiry: %v", b)
	}

	setChangeMode(t, az.fixture, store.ChangeActionRetention, store.ChangeModeTwoPerson)
	id := requestRetentionChange(t, az.fixture)
	a, err := az.env.DB.GetChangeApproval(t.Context(), az.tenantA.ID, mustUUID(t, id))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.ExpiresAt.Sub(a.RequestedAt); got != 72*time.Hour {
		t.Errorf("request window = %s, want 72h", got)
	}
}

func TestLockedSecurityApprovalsCannotBeSwitchedOff(t *testing.T) {
	az := newAuthzFixture(t)
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a",
		map[string]any{"security_locked": true}); rec.Code != http.StatusOK {
		t.Fatalf("lock = %d %s", rec.Code, rec.Body)
	}
	settings := decode(t, az.do(t, http.MethodGet, changeBackend+"/settings", "token-a").Body)["settings"].(map[string]any)
	for _, a := range []string{store.ChangeActionAgentSecretsRotate, store.ChangeActionEnforcementDisable} {
		if settings[a] != store.ChangeModeTwoPerson {
			t.Errorf("%s = %v after locking, want two_person", a, settings[a])
		}
	}
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/settings", "token-a-owner",
		map[string]any{"action": store.ChangeActionAgentSecretsRotate, "mode": "direct"}); rec.Code != http.StatusConflict {
		t.Fatalf("owner switching a locked approval off = %d, want 409", rec.Code)
	}
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a",
		map[string]any{"security_locked": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin unlock = %d, want 403", rec.Code)
	}
	if rec := az.sendJSONWith(t, http.MethodPut, changeBackend+"/policy", "token-a-owner",
		map[string]any{"security_locked": false}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("owner unlock = %d", rec.Code)
	}
	if rec := az.sendJSONWith(t, http.MethodPut, changeBackend+"/settings", "token-a-owner",
		map[string]any{"action": store.ChangeActionAgentSecretsRotate, "mode": "direct"}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("owner switch off after unlock = %d %s", rec.Code, rec.Body)
	}
}

func TestMakingSomeoneAnAdminWaitsForASecondPerson(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, store.ChangeActionRoleGrantAdmin, store.ChangeModeTwoPerson)
	target := az.ids["deployer"].String()

	// Other role changes apply straight away.
	if rec := az.sendJSON(t, http.MethodPatch, "/api/v1/users/"+target, "token-a",
		map[string]any{"role": "auditor"}); rec.Code != http.StatusOK {
		t.Fatalf("to auditor = %d %s", rec.Code, rec.Body)
	}
	rec := az.sendJSON(t, http.MethodPatch, "/api/v1/users/"+target, "token-a", map[string]any{"role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("to admin = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	if u, _ := az.env.DB.FindUserByID(t.Context(), az.tenantA.ID, az.ids["deployer"]); u.Role != "auditor" {
		t.Fatalf("role = %q before approval", u.Role)
	}
	// The requester cannot approve their own.
	if rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("self approve = %d, want 403", rec.Code)
	}
	approve(t, az.fixture, id, "token-a-owner")
	if u, _ := az.env.DB.FindUserByID(t.Context(), az.tenantA.ID, az.ids["deployer"]); u.Role != "admin" {
		t.Fatalf("role = %q after approval, want admin", u.Role)
	}
	if az.countAudit(t, "user.role_change") < 2 {
		t.Error("the approved role change was not audited")
	}

	// An invitation as Admin is the same grant.
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/invitations", "token-a",
		map[string]any{"emails": []string{"new.admin@alpha.example"}, "role": "admin"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("invite admin = %d %s, want 202", rec.Code, rec.Body)
	}
}

func TestIntegrationChangesReplayOnApprovalWithTheSecretSealed(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, store.ChangeActionIntegrationChange, store.ChangeModeTwoPerson)
	const token = "hec-token-do-not-leak-123"
	dest := map[string]any{"name": "soc", "kind": "syslog_tcp", "url": "collector.bank.example:514", "secret": token}
	rec := az.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", dest)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("gated SIEM save = %d %s", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	list := az.do(t, http.MethodGet, changeBackend+"?status=pending", "token-a-owner")
	if strings.Contains(list.Body.String(), token) {
		t.Fatal("the pending request shows the destination's secret")
	}
	if got := decode(t, az.do(t, http.MethodGet, "/api/v1/siem", "token-a").Body); strings.Contains(mustJSON(t, got), `"soc"`) {
		t.Fatal("the destination exists before anyone approved it")
	}
	approve(t, az.fixture, id, "token-a-owner")
	if got := decode(t, az.do(t, http.MethodGet, "/api/v1/siem", "token-a").Body); !strings.Contains(mustJSON(t, got), `"soc"`) {
		t.Fatalf("after approval, destinations = %v", got)
	}

	// Removing it is gated too.
	if rec := az.do(t, http.MethodDelete, "/api/v1/siem/soc", "token-a"); rec.Code != http.StatusAccepted {
		t.Fatalf("gated delete = %d %s", rec.Code, rec.Body)
	}
	// Tenant B's integrations are not gated by tenant A.
	if rec := az.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-b", dest); rec.Code != http.StatusOK {
		t.Fatalf("tenant B save = %d %s, want 200", rec.Code, rec.Body)
	}
}

func TestPublishBeyondPilotStartsOnPilotAndWideningWaits(t *testing.T) {
	az := newAuthzFixture(t)
	setChangeMode(t, az.fixture, store.ChangeActionBundlePublish, store.ChangeModeTwoPerson)
	if rec := az.sendJSON(t, http.MethodPut, changeBackend+"/policy", "token-a",
		map[string]any{"publish_scope": "beyond_pilot"}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin narrowing publish approval = %d, want 403 (owner only)", rec.Code)
	}
	if rec := az.sendJSONWith(t, http.MethodPut, changeBackend+"/policy", "token-a-owner",
		map[string]any{"publish_scope": "beyond_pilot"}, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("owner = %d %s", rec.Code, rec.Body)
	}
	rec := az.sendJSON(t, http.MethodPost, "/api/v1/bundles/publish", "token-a",
		map[string]any{"allow_empty": true, "note": "pilot first"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s, want 201 straight onto the pilot ring", rec.Code, rec.Body)
	}
	var rolloutID string
	var auto bool
	if err := az.env.AdminConn(t).QueryRow(t.Context(), `
		select id::text, auto_promote from policy_rollouts where tenant_id = $1 and status = 'rolling'`,
		az.tenantA.ID).Scan(&rolloutID, &auto); err != nil {
		t.Fatal(err)
	}
	if auto {
		t.Fatal("a pilot-only publish would widen on its own")
	}
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/rollouts/"+rolloutID+"/promote", "token-a", map[string]any{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("widen = %d %s, want 202", rec.Code, rec.Body)
	}
	id := approvalID(t, rec, rec.Body.Bytes())
	approve(t, az.fixture, id, "token-a-owner")
	var ring int
	if err := az.env.AdminConn(t).QueryRow(t.Context(), `
		select ring, auto_promote from policy_rollouts where id = $1`, rolloutID).Scan(&ring, &auto); err != nil {
		t.Fatal(err)
	}
	if ring != store.RingCanary || !auto {
		t.Fatalf("after approval ring=%d auto=%v, want canary and walking on its own", ring, auto)
	}
}

// gaps security L3: a ticketing destination's options -- real names on
// tickets above all -- are an integration change, and wait for a second
// person when the workspace asks, like saving the destination does.
func TestTicketingOptionsAreUnderTheIntegrationChangeGate(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	for _, tok := range []string{"token-a-owner", "token-a-owner2"} {
		u, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenantA.ID, Email: tok + "@alpha.example", Role: "owner"})
		if err != nil {
			t.Fatal(err)
		}
		verifier[tok] = tenancy.Principal{UserID: u.ID, TenantID: f.tenantA.ID, Email: u.Email, Role: "owner"}
	}
	if _, err := f.env.DB.PutTicketingDestination(t.Context(), store.TicketingDestination{
		TenantID: f.tenantA.ID, Name: "hook", URL: "https://tickets.example/hook", Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	setChangeMode(t, f, store.ChangeActionIntegrationChange, store.ChangeModeTwoPerson)
	realNames := func() bool {
		for _, d := range decode(t, f.do(t, http.MethodGet, "/api/v1/ticketing", "token-a").Body)["destinations"].([]any) {
			if m := d.(map[string]any); m["name"] == "hook" {
				return m["include_real_name"] == true
			}
		}
		t.Fatal("destination missing")
		return false
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/ticketing/hook/options", "token-a-owner", map[string]any{"include_real_name": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("real names on with the gate = %d %s, want 202", rec.Code, rec.Body)
	}
	if realNames() {
		t.Fatal("real names went on before anyone approved it")
	}
	approve(t, f, approvalID(t, rec, rec.Body.Bytes()), "token-a-owner2")
	if !realNames() {
		t.Fatal("real names are still off after a second owner approved")
	}

	// Taking real names off sends less, so it is never held.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/ticketing/hook/options", "token-a",
		map[string]any{"include_real_name": false}); rec.Code != http.StatusOK {
		t.Fatalf("real names off = %d %s, want 200", rec.Code, rec.Body)
	}
	if realNames() {
		t.Fatal("real names still on")
	}
}
