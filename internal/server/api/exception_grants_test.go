package api_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// fileException files an exception request from tenant A's device.
func (f *fixture) fileException(t *testing.T, key, duration string, policyID uuid.UUID) store.ApprovalRequest {
	t.Helper()
	req, err := f.env.DB.CreateExceptionRequest(context.Background(), f.tenantA.ID, f.firstDevice(t), store.ExceptionRequest{
		DedupeKey: key, Channel: "browser_upload", ActorUser: "alice@alpha.example",
		Message: "customers.csv to drive.google.com — Exception", Reason: "Sending the reconciliation to the auditor",
		Duration: duration, PolicyID: &policyID, Destination: "drive.google.com",
	})
	if err != nil {
		t.Fatalf("file exception: %v", err)
	}
	return req
}

// document is what the device would fetch now, verified as the agent does.
func (f *fixture) document(t *testing.T, device uuid.UUID) protocol.ExceptionGrants {
	t.Helper()
	ctx := context.Background()
	bundles := bundle.New(f.env.DB, f.sealer, time.Now)
	svc := exceptions.New(f.env.DB, f.sealer, bundles, nil)
	signed, err := svc.DocumentFor(ctx, f.tenantA.ID, device, 0)
	if err != nil || signed == nil {
		t.Fatalf("document: %v", err)
	}
	key, err := bundles.EnsureSigningKey(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := signed.Open(ed25519.PublicKey(key.PublicKey), device.String())
	if err != nil {
		t.Fatalf("open document: %v", err)
	}
	return doc
}

func (f *fixture) listExceptions(t *testing.T, token string) []store.ExceptionGrant {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/exceptions", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list exceptions as %s = %d %s", token, rec.Code, rec.Body)
	}
	var body struct {
		Exceptions []store.ExceptionGrant `json:"exceptions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Exceptions
}

func TestApprovingAnExceptionGrantsItScopedAndShortened(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "No customer data to personal Drive", true)
	policyID := uuid.MustParse(pid)
	req := f.fileException(t, "exception:one", "1d", policyID)
	device := f.firstDevice(t)

	// An auditor reads, and decides nothing.
	if rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a-auditor",
		map[string]any{"approve": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor approve = %d", rec.Code)
	}
	// Longer than asked is refused, and the request stays undecided.
	if rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a-analyst",
		map[string]any{"approve": true, "duration": "1w"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("lengthened approve = %d %s", rec.Code, rec.Body)
	}
	before := time.Now()
	rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a-analyst",
		map[string]any{"approve": true, "duration": "1h", "note": "an hour is enough"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Status    string               `json:"status"`
		Exception store.ExceptionGrant `json:"exception"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	g := out.Exception
	if out.Status != "approved" || g.Duration != "1h" || g.PolicyID != policyID || g.DeviceID != device ||
		g.ActorUser != "alice@alpha.example" || g.Destination != "drive.google.com" || g.Source != "request" {
		t.Fatalf("grant = %+v", g)
	}
	if g.ExpiresAt.Before(before.Add(time.Hour-time.Minute)) || g.ExpiresAt.After(time.Now().Add(time.Hour+time.Minute)) {
		t.Errorf("expires %v, want an hour from now", g.ExpiresAt)
	}

	// Every role reads what is in force; another tenant sees nothing.
	if got := f.listExceptions(t, "token-a-auditor"); len(got) != 1 || got[0].ID != g.ID || got[0].Hostname == "" {
		t.Errorf("auditor list = %+v", got)
	}
	if got := f.listExceptions(t, "token-b"); len(got) != 0 {
		t.Errorf("tenant B sees %d exceptions", len(got))
	}

	// The device's signed document carries it, scoped as approved.
	doc := f.document(t, device)
	if len(doc.Grants) != 1 || doc.Grants[0].PolicyID != pid || doc.Grants[0].Users[0] != "alice@alpha.example" ||
		doc.Grants[0].Domains[0] != "drive.google.com" || !doc.Grants[0].Expires.Equal(g.ExpiresAt) {
		t.Errorf("document grants = %+v", doc.Grants)
	}
	if len(doc.Decisions) != 1 || doc.Decisions[0].Status != "approved" || doc.Decisions[0].Expires == nil {
		t.Errorf("document decisions = %+v", doc.Decisions)
	}
	if len(doc.CodeKey) != exceptioncode.KeySize {
		t.Errorf("no code key in the document")
	}

	audit := f.auditActions(t, f.tenantA.ID, "approval.decide")
	if len(audit) != 1 {
		t.Fatalf("approval.decide audit rows = %d", len(audit))
	}
	detail, _ := json.Marshal(audit[0].Detail)
	for _, want := range []string{`"granted_duration":"1h"`, `"requested_duration":"1d"`, g.ID.String()} {
		if !strings.Contains(string(detail), want) {
			t.Errorf("audit detail %s lacks %s", detail, want)
		}
	}
}

func TestApprovingWithoutNarrowingCoversAnyDestination(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "P", true)
	req := f.fileException(t, "exception:wide", "1h", uuid.MustParse(pid))
	rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true, "narrow": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if got := f.listExceptions(t, "token-a"); len(got) != 1 || got[0].Destination != "" || got[0].Duration != "1h" {
		t.Errorf("grant = %+v", got)
	}
}

func TestDecliningAnExceptionTellsTheDeviceAndGrantsNothing(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "P", true)
	req := f.fileException(t, "exception:no", "1d", uuid.MustParse(pid))
	device := f.firstDevice(t)
	before := f.document(t, device).Seq

	if rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": false, "note": "use the approved share"}); rec.Code != http.StatusOK {
		t.Fatalf("decline = %d %s", rec.Code, rec.Body)
	}
	doc := f.document(t, device)
	if doc.Seq <= before {
		t.Errorf("seq %d did not move past %d", doc.Seq, before)
	}
	if len(doc.Grants) != 0 || len(f.listExceptions(t, "token-a")) != 0 {
		t.Errorf("a declined request granted something: %+v", doc.Grants)
	}
	if len(doc.Decisions) != 1 || doc.Decisions[0].Status != "denied" || doc.Decisions[0].Note != "use the approved share" ||
		doc.Decisions[0].PolicyName != "P" {
		t.Errorf("decisions = %+v", doc.Decisions)
	}
}

func TestRevokingAnExceptionIsAuditedAndReachesTheDevice(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "P", true)
	req := f.fileException(t, "exception:rev", "1w", uuid.MustParse(pid))
	if rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true}); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d", rec.Code)
	}
	g := f.listExceptions(t, "token-a")[0]
	path := "/api/v1/exceptions/" + g.ID.String() + "/revoke"

	if rec := f.postJSON(t, path, "token-a-auditor", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor revoke = %d", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-b", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B revoke = %d", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"note": "project finished"}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, path, "token-a", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("second revoke = %d, want 404", rec.Code)
	}
	if got := f.listExceptions(t, "token-a"); len(got) != 0 {
		t.Errorf("still in force: %+v", got)
	}
	if doc := f.document(t, f.firstDevice(t)); len(doc.Grants) != 0 {
		t.Errorf("the document still carries it: %+v", doc.Grants)
	}
	if rows := f.auditActions(t, f.tenantA.ID, "exception.revoke"); len(rows) != 1 {
		t.Errorf("exception.revoke audit rows = %d", len(rows))
	}
}

func TestAnOfflineCodeVerifiesOnlyOnItsDeviceAndIsNeverAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	pid, _ := f.policy(t, "No customer data to personal Drive", true)
	device := f.firstDevice(t)
	path := "/api/v1/devices/" + device.String() + "/exception-code"
	body := map[string]any{"policy_id": pid, "duration": "1d", "reason": "laptop offline at the client site"}

	if rec := f.postJSON(t, path, "token-a-auditor", body); rec.Code != http.StatusForbidden {
		t.Errorf("auditor = %d", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-b", body); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B = %d, want 404 for a device it does not have", rec.Code)
	}
	for name, bad := range map[string]map[string]any{
		"no reason":      {"policy_id": pid, "duration": "1d"},
		"bad duration":   {"policy_id": pid, "duration": "1y", "reason": "r"},
		"no policy":      {"duration": "1d", "reason": "r"},
		"unknown policy": {"policy_id": uuid.NewString(), "duration": "1d", "reason": "r"},
	} {
		if rec := f.postJSON(t, path, "token-a", bad); rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}

	rec := f.postJSON(t, path, "token-a-analyst", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("generate = %d %s", rec.Code, rec.Body)
	}
	var code exceptions.Code
	if err := json.Unmarshal(rec.Body.Bytes(), &code); err != nil {
		t.Fatal(err)
	}
	if len(code.Code) != 14 || code.PolicyName != "No customer data to personal Drive" {
		t.Fatalf("code = %+v", code)
	}

	// The device verifies it with the key its document carries.
	doc := f.document(t, device)
	claim, err := exceptioncode.Verify(doc.CodeKey, device.String(), code.Code, []string{pid}, time.Now())
	if err != nil || claim.PolicyID != pid || !claim.Expires.Equal(code.ExpiresAt) {
		t.Fatalf("verify on its device: %+v %v", claim, err)
	}
	// Another device's key does not.
	other := uuid.New()
	if _, err := exceptioncode.Verify(exceptioncode.DeviceKey(doc.CodeKey, other.String()), other.String(),
		code.Code, []string{pid}, time.Now()); err == nil {
		t.Error("the code verified for another device")
	}
	// Not delivered online: the code is the grant.
	if len(doc.Grants) != 0 {
		t.Errorf("an offline code was delivered online: %+v", doc.Grants)
	}

	// Audited, without the code.
	rows := f.auditActions(t, f.tenantA.ID, "exception.code.generate")
	if len(rows) != 1 {
		t.Fatalf("audit rows = %d", len(rows))
	}
	detail, _ := json.Marshal(rows[0].Detail)
	norm, _ := exceptioncode.Normalize(code.Code)
	if strings.Contains(string(detail), code.Code) || strings.Contains(string(detail), norm) {
		t.Errorf("the code is in the audit log: %s", detail)
	}

	// A second code draws the next number; revoking the first sends it to
	// the device as withdrawn.
	second := f.postJSON(t, path, "token-a", body)
	if second.Code != http.StatusOK || strings.Contains(second.Body.String(), code.Code) {
		t.Fatalf("second code = %d %s", second.Code, second.Body)
	}
	if rec := f.postJSON(t, "/api/v1/exceptions/"+code.GrantID.String()+"/revoke", "token-a", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("revoke code = %d %s", rec.Code, rec.Body)
	}
	doc = f.document(t, device)
	if len(doc.RevokedCodes) != 1 || exceptioncode.CodeKey(doc.RevokedCodes[0].Seq, doc.RevokedCodes[0].Expires) != claim.Key() {
		t.Errorf("revoked codes = %+v, want the first code", doc.RevokedCodes)
	}

	// The tenant key is sealed, and the KEK check can open it.
	var sealed []byte
	if err := f.env.AdminConn(t).QueryRow(ctx, `select key_sealed from exception_code_keys where tenant_id = $1`,
		f.tenantA.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sealer.Open(ctx, sealed); err != nil {
		t.Errorf("sealed key does not open: %v", err)
	}
}

// A week's offline code is the same decision as approving a week's
// exception, so it asks for step-up the same way; a day's never.
func TestAWeeksOfflineCodeAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	pid, _ := f.policy(t, "No source code to USB", true)
	path := "/api/v1/devices/" + f.firstDevice(t).String() + "/exception-code"
	week := map[string]any{"policy_id": pid, "duration": "1w", "reason": "a week at the client site, no network"}
	day := map[string]any{"policy_id": pid, "duration": "1d", "reason": "a day at the client site, no network"}
	grants := func() int {
		var n int
		if err := f.env.AdminConn(t).QueryRow(context.Background(),
			`select count(*) from exception_grants where tenant_id = $1`, f.tenantA.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	cookie := f.signIn(t, "token-a")

	// No factor proven: refused, and no code drawn.
	rec := f.idReq(t, http.MethodPost, path, cookie, week, reason(goodReason))
	got := decode(t, rec.Body)
	if rec.Code != http.StatusForbidden || got["code"] != "step_up_required" || got["action"] != "exception.code_long" {
		t.Fatalf("a week without a factor = %d %v", rec.Code, got)
	}
	if n := grants(); n != 0 {
		t.Errorf("a refused code left %d grants", n)
	}
	if rows := f.auditActions(t, f.tenantA.ID, "exception.code.generate"); len(rows) != 0 {
		t.Errorf("a refused code was audited as issued: %d rows", len(rows))
	}

	// A day's code needs none.
	if rec := f.idReq(t, http.MethodPost, path, cookie, day, nil); rec.Code != http.StatusOK {
		t.Fatalf("a day's code = %d %s", rec.Code, rec.Body)
	}
	if n := grants(); n != 1 {
		t.Errorf("grants after a day's code = %d, want 1", n)
	}

	// A fresh factor and a reason: the week's code is issued, the step-up on
	// its audit row.
	f.enrolTOTP(t, cookie)
	if rec := f.idReq(t, http.MethodPost, path, cookie, week, nil); errorCode(t, rec) != "step_up_required" {
		t.Errorf("a week with a fresh factor and no reason = %d %s", rec.Code, rec.Body)
	}
	if rec := f.idReq(t, http.MethodPost, path, cookie, week, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("a week with step-up = %d %s", rec.Code, rec.Body)
	}
	if n := grants(); n != 2 {
		t.Errorf("grants after the week's code = %d, want 2", n)
	}
	d := f.auditDetails(t, "exception.code.generate")
	if len(d) != 2 || !strings.Contains(d[1], `"step_up"`) || !strings.Contains(d[1], goodReason) {
		t.Errorf("exception.code.generate audit = %v, want the step-up on the week's row", d)
	}
	if got := f.auditDetails(t, "stepup.authorise"); len(got) != 1 || !strings.Contains(got[0], "exception.code_long") {
		t.Errorf("stepup.authorise = %v", got)
	}
}

// The user an exception covers follows the pseudonym rule every list
// follows: the list, the approve response and the revoke response.
func TestExceptionGrantsFollowThePseudonymRule(t *testing.T) {
	f := adaptiveFixture(t)
	pid, _ := f.policy(t, "No customer data to personal Drive", true)
	policyID := uuid.MustParse(pid)
	f.pseudonymsOnOnePerson(t)

	approve := func(key, token string) store.ExceptionGrant {
		t.Helper()
		req := f.fileException(t, key, "1d", policyID)
		rec := f.postJSON(t, "/api/v1/approvals/"+req.ID.String()+"/decide", token, map[string]any{"approve": true})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s approve = %d %s", token, rec.Code, rec.Body)
		}
		var out struct {
			Exception store.ExceptionGrant `json:"exception"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Exception
	}
	revoke := func(id uuid.UUID, token string) store.ExceptionGrant {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/exceptions/"+id.String()+"/revoke", token, map[string]any{})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s revoke = %d %s", token, rec.Code, rec.Body)
		}
		var g store.ExceptionGrant
		if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
			t.Fatal(err)
		}
		return g
	}

	// Approve: the analyst is shown a pseudonym, the owner the recorded user.
	byAnalyst := approve("exception:pp-analyst", "token-a-analyst")
	pseudonym := byAnalyst.ActorUser
	if !pseudonymShape.MatchString(pseudonym) {
		t.Fatalf("analyst approve response actor_user = %q, want a pseudonym", pseudonym)
	}
	byOwner := approve("exception:pp-owner", "token-a-owner")
	if byOwner.ActorUser != "alice@alpha.example" {
		t.Errorf("owner approve response actor_user = %q, want the recorded user", byOwner.ActorUser)
	}

	// List: every role without people.identify sees the same pseudonym.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/exceptions", token); strings.Contains(rec.Body.String(), "alice") {
			t.Errorf("%s exceptions list names the user: %s", token, rec.Body)
		}
		got := f.listExceptions(t, token)
		if len(got) != 2 || got[0].ActorUser != pseudonym || got[1].ActorUser != pseudonym {
			t.Errorf("%s list = %+v, want %q on both", token, got, pseudonym)
		}
	}
	owner := f.listExceptions(t, "token-a-owner")
	if len(owner) != 2 || owner[0].ActorUser != "alice@alpha.example" || owner[1].ActorUser != "alice@alpha.example" {
		t.Errorf("owner list = %+v, want the recorded user", owner)
	}

	// Revoke: the same rule.
	if g := revoke(byAnalyst.ID, "token-a-analyst"); g.ActorUser != pseudonym {
		t.Errorf("analyst revoke response actor_user = %q, want %q", g.ActorUser, pseudonym)
	}
	if g := revoke(byOwner.ID, "token-a-owner"); g.ActorUser != "alice@alpha.example" {
		t.Errorf("owner revoke response actor_user = %q, want the recorded user", g.ActorUser)
	}

	// Pseudonyms off: everyone sees the recorded user, as before.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner", map[string]any{"pseudonymise_users": false}); rec.Code != http.StatusOK {
		t.Fatalf("pseudonyms off = %d %s", rec.Code, rec.Body)
	}
	plain := approve("exception:pp-off", "token-a-analyst")
	if plain.ActorUser != "alice@alpha.example" {
		t.Errorf("pseudonyms off: approve response actor_user = %q", plain.ActorUser)
	}
	for _, token := range []string{"token-a-owner", "token-a", "token-a-analyst", "token-a-auditor"} {
		if got := f.listExceptions(t, token); len(got) != 1 || got[0].ActorUser != "alice@alpha.example" {
			t.Errorf("pseudonyms off: %s list = %+v", token, got)
		}
	}
	if g := revoke(plain.ID, "token-a-analyst"); g.ActorUser != "alice@alpha.example" {
		t.Errorf("pseudonyms off: revoke response actor_user = %q", g.ActorUser)
	}
}
