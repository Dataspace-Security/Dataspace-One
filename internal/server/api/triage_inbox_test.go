package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The triage inbox API: tags, bulk actions, the waiting status, false-positive
// detail, escalation to a manager, trusted activity and the tuning view.

func (f *fixture) incident(t *testing.T, tenant store.Tenant, id uuid.UUID) store.Incident {
	t.Helper()
	inc, err := f.env.DB.GetIncident(context.Background(), tenant.ID, id)
	if err != nil {
		t.Fatalf("get incident: %v", err)
	}
	return inc
}

func TestIncidentTagsNeedTriageAndAreAudited(t *testing.T) {
	f := newFixture(t)
	id, _ := seedIncident(t, f, f.tenantA, nil)
	path := "/api/v1/incidents/" + id.String() + "/tags"

	if rec := f.postJSON(t, path, "token-a-auditor", map[string]any{"add": []string{"vip"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor tagging = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-b", map[string]any{"add": []string{"vip"}}); rec.Code != http.StatusNotFound {
		t.Fatalf("another tenant tagging = %d, want 404", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"add": []string{"Bad<Tag>"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed tag = %d, want 400", rec.Code)
	}

	rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"add": []string{"VIP", "payroll  run"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("tag = %d %s", rec.Code, rec.Body)
	}
	if got := f.incident(t, f.tenantA, id).Tags; strings.Join(got, ",") != "payroll run,vip" {
		t.Fatalf("tags = %v, want normalised [payroll run vip]", got)
	}
	rec = f.postJSON(t, path, "token-a-analyst", map[string]any{"remove": []string{"vip"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("untag = %d %s", rec.Code, rec.Body)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "incident.tag")); n != 1 {
		t.Errorf("incident.tag audit entries = %d, want 1", n)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "incident.untag")); n != 1 {
		t.Errorf("incident.untag audit entries = %d, want 1", n)
	}

	// The list carries tags and the counts for every status.
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents", "token-a-auditor").Body)
	counts := list["counts"].(map[string]any)
	if counts["new"] != float64(1) || counts["waiting"] != float64(0) {
		t.Errorf("counts = %v", counts)
	}
	first := list["incidents"].([]any)[0].(map[string]any)
	if tags := first["tags"].([]any); len(tags) != 1 || tags[0] != "payroll run" {
		t.Errorf("listed tags = %v", tags)
	}
}

func TestWaitingStatusAndFalsePositiveDetail(t *testing.T) {
	f := newFixture(t)
	id, _ := seedIncident(t, f, f.tenantA, nil)
	base := "/api/v1/incidents/" + id.String()

	if rec := f.postJSON(t, base+"/status", "token-a-analyst", map[string]any{"status": "waiting"}); rec.Code != http.StatusOK {
		t.Fatalf("set waiting = %d %s", rec.Code, rec.Body)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/incidents?status=waiting", "token-a")
	if rec.Code != http.StatusOK || len(decode(t, rec.Body)["incidents"].([]any)) != 1 {
		t.Fatalf("?status=waiting = %d", rec.Code)
	}

	if rec := f.postJSON(t, base+"/resolve", "token-a-analyst", map[string]any{
		"resolution": "true_positive", "fp_detector": "pan",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("false-positive detail on a true positive = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, base+"/resolve", "token-a-analyst", map[string]any{
		"resolution": "false_positive", "fp_cause": "bad luck",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown cause = %d, want 400", rec.Code)
	}
	if rec := f.postJSON(t, base+"/resolve", "token-a-analyst", map[string]any{
		"resolution": "false_positive", "fp_detector": "PAN", "fp_cause": "detector",
	}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body)
	}
	if got := f.incident(t, f.tenantA, id); got.FPDetector != "pan" || got.FPCause != "detector" {
		t.Fatalf("incident = %+v", got)
	}
	entries := f.auditActions(t, f.tenantA.ID, "incident.resolve")
	if len(entries) != 1 || !strings.Contains(string(entries[0].Detail), `"fp_detector":"pan"`) {
		t.Fatalf("audit = %+v", entries)
	}
}

// A stale tab's write is refused with 409 and changes nothing (H3).
func TestIncidentWritesConflictWhenStale(t *testing.T) {
	f := newFixture(t)
	id, _ := seedIncident(t, f, f.tenantA, nil)
	base := "/api/v1/incidents/" + id.String()

	if rec := f.postJSON(t, base+"/resolve", "token-a-analyst", map[string]any{
		"resolution": "true_positive", "expected_status": "new",
	}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body)
	}
	rec := f.postJSON(t, base+"/status", "token-a-analyst", map[string]any{
		"status": "waiting", "expected_status": "new",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale status change = %d %s, want 409", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["code"] != "incident_changed" || body["current_status"] != "resolved" ||
		!strings.Contains(body["error"].(string), "changed in another tab or by someone else") {
		t.Fatalf("conflict body = %v", body)
	}
	if got := f.incident(t, f.tenantA, id); got.Status != "resolved" || got.Resolution == nil {
		t.Fatalf("the stale write reopened the incident: %+v", got)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "incident.status")); n != 0 {
		t.Fatalf("a refused change was audited %d times", n)
	}
	if rec := f.postJSON(t, base+"/resolve", "token-a-analyst", map[string]any{
		"resolution": "false_positive", "expected_status": "investigating",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("stale resolve = %d, want 409", rec.Code)
	}
	if rec := f.postJSON(t, base+"/assign", "token-a-analyst", map[string]any{
		"assigned_to": nil, "expected_assigned_to": uuid.NewString(),
	}); rec.Code != http.StatusConflict {
		t.Fatalf("stale release = %d, want 409", rec.Code)
	}
	if rec := f.postJSON(t, base+"/status", "token-a-analyst", map[string]any{
		"status": "waiting", "expected_status": "archived",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown expected_status = %d, want 400", rec.Code)
	}
	// With the right expectation, reopening works.
	if rec := f.postJSON(t, base+"/status", "token-a-analyst", map[string]any{
		"status": "investigating", "expected_status": "resolved",
	}); rec.Code != http.StatusOK {
		t.Fatalf("reopen = %d %s", rec.Code, rec.Body)
	}
}

// A bulk resolve carries its justification into each incident's history,
// as an ordinary note the audit entry points at (I-3).
func TestBulkResolveRecordsTheNote(t *testing.T) {
	f := newFixture(t)
	a1, _ := seedIncident(t, f, f.tenantA, nil)
	a2, _ := seedIncident(t, f, f.tenantA, nil)

	rec := f.postJSON(t, "/api/v1/incidents/bulk", "token-a-analyst", map[string]any{
		"ids": []string{a1.String(), a2.String()}, "action": "resolve",
		"resolution": "false_positive", "fp_cause": "detector",
		"note": "  Test files from the QA share  ",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk resolve = %d %s", rec.Code, rec.Body)
	}
	for _, id := range []uuid.UUID{a1, a2} {
		notes, err := f.env.DB.ListIncidentNotes(context.Background(), f.tenantA.ID, id)
		if err != nil || len(notes) != 1 || notes[0].Body != "Test files from the QA share" {
			t.Fatalf("notes on %s = %+v, %v", id, notes, err)
		}
	}
	entries := f.auditActions(t, f.tenantA.ID, "incident.resolve")
	if len(entries) != 2 {
		t.Fatalf("resolve audit entries = %d, want 2", len(entries))
	}
	for _, e := range entries {
		if !strings.Contains(string(e.Detail), `"note_id"`) || !strings.Contains(string(e.Detail), `"bulk":true`) {
			t.Fatalf("audit detail = %s, want the note's id", e.Detail)
		}
	}
	if rec := f.postJSON(t, "/api/v1/incidents/bulk", "token-a-analyst", map[string]any{
		"ids": []string{a1.String()}, "action": "resolve", "resolution": "true_positive",
		"note": strings.Repeat("x", 8001),
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("over-long note = %d, want 400", rec.Code)
	}
}

func TestBulkActions(t *testing.T) {
	f := newFixture(t)
	a1, _ := seedIncident(t, f, f.tenantA, nil)
	a2, _ := seedIncident(t, f, f.tenantA, nil)
	b1, _ := seedIncident(t, f, f.tenantB, nil)
	ids := []string{a1.String(), a2.String(), b1.String()}

	if rec := f.postJSON(t, "/api/v1/incidents/bulk", "token-a-auditor", map[string]any{
		"ids": ids, "action": "tag", "tags": []string{"x"},
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor bulk = %d, want 403", rec.Code)
	}
	for name, body := range map[string]map[string]any{
		"no ids":          {"ids": []string{}, "action": "tag", "tags": []string{"x"}},
		"unknown action":  {"ids": ids, "action": "delete"},
		"bad resolution":  {"ids": ids, "action": "resolve", "resolution": "meh"},
		"no tags":         {"ids": ids, "action": "tag"},
		"auditor as user": {"ids": ids, "action": "assign", "assigned_to": f.userID(t, "auditor@alpha.example")},
	} {
		if rec := f.postJSON(t, "/api/v1/incidents/bulk", "token-a-analyst", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}

	bulk := func(body map[string]any) map[string]any {
		t.Helper()
		body["ids"] = ids
		rec := f.postJSON(t, "/api/v1/incidents/bulk", "token-a-analyst", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("bulk %v = %d %s", body["action"], rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}

	analyst := f.userID(t, "analyst@alpha.example")
	if got := bulk(map[string]any{"action": "assign", "assigned_to": analyst}); got["skipped"] != float64(1) {
		t.Fatalf("assign = %v, want tenant B's incident skipped", got)
	}
	bulk(map[string]any{"action": "tag", "tags": []string{"Payroll", "vip"}})
	bulk(map[string]any{"action": "untag", "tags": []string{"vip"}})
	got := bulk(map[string]any{"action": "resolve", "resolution": "false_positive", "fp_cause": "destination"})
	if len(got["changed"].([]any)) != 2 {
		t.Fatalf("resolve = %v", got)
	}
	for _, id := range []uuid.UUID{a1, a2} {
		inc := f.incident(t, f.tenantA, id)
		if inc.Status != "resolved" || inc.FPCause != "destination" || strings.Join(inc.Tags, ",") != "payroll" ||
			inc.AssignedTo == nil || inc.AssignedTo.String() != analyst {
			t.Fatalf("incident after bulk = %+v", inc)
		}
	}
	if inc := f.incident(t, f.tenantB, b1); inc.Status != "new" || len(inc.Tags) != 0 {
		t.Fatalf("tenant B's incident was changed through tenant A: %+v", inc)
	}

	// One audit entry per incident changed, on that incident.
	for action, want := range map[string]int{"incident.assign": 2, "incident.tag": 2, "incident.untag": 2, "incident.resolve": 2} {
		entries := f.auditActions(t, f.tenantA.ID, action)
		if len(entries) != want {
			t.Errorf("%s audit entries = %d, want %d", action, len(entries), want)
		}
		for _, e := range entries {
			if !strings.Contains(string(e.Detail), `"bulk":true`) {
				t.Errorf("%s entry not marked bulk: %s", action, e.Detail)
			}
		}
	}

	// Resolving again skips what is already resolved.
	if got := bulk(map[string]any{"action": "resolve", "resolution": "true_positive"}); len(got["changed"].([]any)) != 0 {
		t.Fatalf("re-resolve changed %v", got["changed"])
	}
}

func (f *fixture) userID(t *testing.T, email string) string {
	t.Helper()
	u, err := f.env.DB.FindUser(context.Background(), f.tenantA.Slug, email)
	if err != nil {
		t.Fatalf("find %s: %v", email, err)
	}
	return u.ID.String()
}

func TestEscalateToManager(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id, _ := seedIncident(t, f, f.tenantA, nil) // the subject is priya@alpha.example
	base := "/api/v1/incidents/" + id.String()

	// Nobody is known: the button explains why.
	state := decode(t, f.do(t, http.MethodGet, base+"/escalation", "token-a-auditor").Body)
	if state["available"] != false || !strings.Contains(state["reason"].(string), "No directory record") {
		t.Fatalf("unknown subject = %v", state)
	}
	priya, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "priya@alpha.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	state = decode(t, f.do(t, http.MethodGet, base+"/escalation", "token-a").Body)
	if state["available"] != false || !strings.Contains(state["reason"].(string), "has not sent a manager") {
		t.Fatalf("no manager = %v", state)
	}
	if rec := f.postJSON(t, base+"/escalate", "token-a-analyst", map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("escalate with no manager = %d, want 409", rec.Code)
	}

	if _, err := f.env.DB.SetUserManager(ctx, f.tenantA.ID, priya.ID, "meera@alpha.example"); err != nil {
		t.Fatal(err)
	}
	state = decode(t, f.do(t, http.MethodGet, base+"/escalation", "token-a").Body)
	if state["available"] != true || state["manager"] != "meera@alpha.example" {
		t.Fatalf("known manager = %v", state)
	}
	if rec := f.postJSON(t, base+"/escalate", "token-a-auditor", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor escalating = %d, want 403", rec.Code)
	}

	before := f.mailer.count()
	rec := f.postJSON(t, base+"/escalate", "token-a-analyst", map[string]any{"note": "Please confirm this was for the audit."})
	if rec.Code != http.StatusOK {
		t.Fatalf("escalate = %d %s", rec.Code, rec.Body)
	}
	if f.mailer.count() != before+1 {
		t.Fatalf("emails sent = %d, want 1", f.mailer.count()-before)
	}
	mail, _ := f.mailer.last()
	if mail.To != "meera@alpha.example" {
		t.Fatalf("email went to %q", mail.To)
	}
	for _, want := range []string{"priya@alpha.example", "analyst@alpha.example", "incidents?id=" + id.String(),
		"Please confirm this was for the audit.", "a copy to a USB drive"} {
		if !strings.Contains(mail.Body, want) {
			t.Errorf("email lacks %q:\n%s", want, mail.Body)
		}
	}
	// Only what the manager needs: never the file.
	for _, leak := range []string{"customers.csv", "RESTRICTED", "isk score"} {
		if strings.Contains(mail.Body+mail.Subject, leak) {
			t.Errorf("email carries %q:\n%s", leak, mail.Body)
		}
	}
	if inc := f.incident(t, f.tenantA, id); inc.ManagerEscalatedAt == nil {
		t.Fatal("the escalation was not recorded on the incident")
	}
	if entries := f.auditActions(t, f.tenantA.ID, "incident.escalate"); len(entries) != 1 ||
		strings.Contains(string(entries[0].Detail), "Please confirm") {
		t.Fatalf("audit = %+v (one entry, without the note's text)", entries)
	}

	// A double click does not send a second email.
	if rec := f.postJSON(t, base+"/escalate", "token-a-analyst", map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("second escalation = %d, want 409", rec.Code)
	}
	if f.mailer.count() != before+1 {
		t.Fatal("a second email went out")
	}
}

func TestEscalationNeedsAMailer(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.Mailer = nil })
	id, _ := seedIncident(t, f, f.tenantA, nil)
	state := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents/"+id.String()+"/escalation", "token-a").Body)
	if state["available"] != false || !strings.Contains(state["reason"].(string), "Email is not configured") {
		t.Fatalf("no mailer = %v", state)
	}
}

func TestSCIMRecordsTheManager(t *testing.T) {
	f := newFixture(t)
	token, _ := f.createAPIKey(t, "token-a", "entra", []string{"scim"}, 30)
	manager := f.userID(t, "admin@alpha.example")

	user := scimUser("neha@alpha.example", "analyst")
	user["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"] = map[string]any{
		"manager": map[string]any{"value": manager},
	}
	rec := f.scim(t, http.MethodPost, "/scim/v2/Users", token, user)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	uid := uuid.MustParse(id)
	got, _ := f.env.DB.UserManager(context.Background(), f.tenantA.ID, uid)
	if got != "admin@alpha.example" {
		t.Fatalf("manager = %q, want the manager's address resolved from their id", got)
	}

	// Entra's PATCH shape: the path names the attribute, the value is the id
	// or an address; remove clears it.
	patch := func(ops ...map[string]any) {
		t.Helper()
		rec := f.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, token, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": ops,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("patch = %d %s", rec.Code, rec.Body)
		}
	}
	patch(map[string]any{"op": "Replace",
		"path":  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager",
		"value": "lead@alpha.example"})
	if got, _ := f.env.DB.UserManager(context.Background(), f.tenantA.ID, uid); got != "lead@alpha.example" {
		t.Fatalf("patched manager = %q", got)
	}
	patch(map[string]any{"op": "Remove", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager"})
	if got, _ := f.env.DB.UserManager(context.Background(), f.tenantA.ID, uid); got != "" {
		t.Fatalf("removed manager = %q", got)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "scim.user.manager")); n != 3 {
		t.Errorf("scim.user.manager audit entries = %d, want 3", n)
	}
	// A PUT without the extension leaves it alone.
	patch(map[string]any{"op": "add", "value": map[string]any{
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager": map[string]any{"value": "lead@alpha.example"}}})
	if rec := f.scim(t, http.MethodPut, "/scim/v2/Users/"+id, token, scimUser("neha@alpha.example", "analyst")); rec.Code != http.StatusOK {
		t.Fatalf("put = %d %s", rec.Code, rec.Body)
	}
	if got, _ := f.env.DB.UserManager(context.Background(), f.tenantA.ID, uid); got != "lead@alpha.example" {
		t.Fatalf("a PUT without the extension changed the manager to %q", got)
	}
}

func TestTrustedActivity(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	policyID := f.policyWith(t, "Uploads", "block")

	if rec := f.postJSON(t, "/api/v1/trusted-activity", "token-a-analyst", map[string]any{"destination": "partner.example"}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst trusting = %d, want 403", rec.Code)
	}
	for name, body := range map[string]map[string]any{
		"not a host":     {"destination": "not a host"},
		"both":           {"destination": "a.example", "destination_group": "x"},
		"unknown group":  {"destination_group": "nope"},
		"unknown policy": {"destination": "a.example", "policy_id": uuid.NewString()},
	} {
		if rec := f.postJSON(t, "/api/v1/trusted-activity", "token-a", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, rec.Code)
		}
	}

	rec := f.postJSON(t, "/api/v1/trusted-activity", "token-a", map[string]any{
		"destination": "https://Files.Partner.Example/upload", "policy_id": policyID, "note": "contracted vendor",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	entry := decode(t, rec.Body)
	entryID := entry["id"].(string)
	if entry["destination"] != "files.partner.example" || entry["policy_name"] != "Uploads" {
		t.Fatalf("entry = %v", entry)
	}
	if rec := f.postJSON(t, "/api/v1/trusted-activity", "token-a", map[string]any{
		"destination": "files.partner.example", "policy_id": policyID,
	}); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate = %d, want 409", rec.Code)
	}

	// An event to it is recorded and opens nothing.
	devices, _ := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	pid := uuid.MustParse(policyID)
	res, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: time.Now(),
		Channel: "browser_upload", Operation: "upload", ActorUser: "priya@alpha.example",
		DestinationKind: "external", DestinationDetail: "files.partner.example",
		Verdict: "block", PolicyID: &pid, DedupeKey: "trusted-" + uuid.NewString(),
		Severity: "high", CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil || !res.Accepted || res.IncidentID != nil {
		t.Fatalf("trusted ingest = %+v %v", res, err)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/trusted-activity", "token-a-auditor").Body)
	entries := list["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["events_kept"] != float64(1) {
		t.Fatalf("list = %v", list)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/trusted-activity", "token-b"); len(decode(t, rec.Body)["entries"].([]any)) != 0 {
		t.Fatal("another tenant sees the entry")
	}

	// Remove and restore, both audited; the other tenant cannot touch it.
	if rec := f.postJSON(t, "/api/v1/trusted-activity/"+entryID+"/remove", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("other tenant remove = %d, want 404", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/trusted-activity/"+entryID+"/remove", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/trusted-activity/"+entryID+"/remove", "token-a", nil); rec.Code != http.StatusConflict {
		t.Fatalf("second remove = %d, want 409", rec.Code)
	}
	if got := decode(t, f.do(t, http.MethodGet, "/api/v1/trusted-activity?removed=1", "token-a").Body)["entries"].([]any); len(got) != 1 ||
		got[0].(map[string]any)["removed_at"] == nil {
		t.Fatalf("removed list = %v", got)
	}
	if rec := f.postJSON(t, "/api/v1/trusted-activity/"+entryID+"/restore", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("restore = %d %s", rec.Code, rec.Body)
	}
	for _, action := range []string{"trusted_activity.create", "trusted_activity.remove", "trusted_activity.restore"} {
		if n := len(f.auditActions(t, f.tenantA.ID, action)); n != 1 {
			t.Errorf("%s audit entries = %d, want 1", action, n)
		}
	}
}

func TestTuningView(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	policyID := uuid.MustParse(f.policyWith(t, "PAN in uploads", "block"))
	devices, _ := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	analyst := uuid.MustParse(f.userID(t, "analyst@alpha.example"))

	ingest := func(count int, verdict, justification string, incident bool) *uuid.UUID {
		res, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: time.Now(),
			Channel: "browser_upload", Operation: "upload",
			Matches: json.RawMessage(`{"pan": {"count": ` + strconv.Itoa(count) + `, "confidence": 0.9}}`),
			Verdict: verdict, PolicyID: &policyID, Justification: justification,
			DedupeKey: "tune-" + uuid.NewString(), Severity: "high", CreateIncident: incident,
		}, func(int) (int, json.RawMessage) { return 60, nil })
		if err != nil {
			t.Fatal(err)
		}
		return res.IncidentID
	}
	for _, c := range []struct {
		count      int
		resolution string
	}{{1, "false_positive"}, {2, "false_positive"}, {1, "false_positive"}, {8, "true_positive"}} {
		id := ingest(c.count, "block", "", true)
		if err := f.env.DB.ResolveIncidentAs(ctx, f.tenantA.ID, *id, store.Resolution{Resolution: c.resolution}, analyst); err != nil {
			t.Fatal(err)
		}
	}
	ingest(1, "justify", "Customer asked", false)
	ingest(1, "justify", "customer asked", false)

	rec := f.do(t, http.MethodGet, "/api/v1/incidents/tuning?days=7", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("tuning = %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Policies []struct {
			PolicyName     string  `json:"policy_name"`
			Rate           float64 `json:"rate"`
			FalsePositives int     `json:"false_positives"`
		} `json:"policies"`
		Suggestions []struct {
			Kind     string `json:"kind"`
			PolicyID string `json:"policy_id"`
			Proposed string `json:"proposed"`
		} `json:"suggestions"`
		Warnings []struct {
			PolicyName string `json:"policy_name"`
			Prompts    int    `json:"prompts"`
			Proceeded  int    `json:"proceeded"`
			Reasons    []struct {
				Reason string `json:"reason"`
				Count  int    `json:"count"`
			} `json:"reasons"`
		} `json:"warnings"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Policies) != 1 || body.Policies[0].Rate != 0.75 || body.Policies[0].FalsePositives != 3 {
		t.Fatalf("policies = %+v", body.Policies)
	}
	if len(body.Suggestions) == 0 || body.Suggestions[0].Kind != "raise_min_count" ||
		body.Suggestions[0].Proposed != "3" || body.Suggestions[0].PolicyID != policyID.String() {
		t.Fatalf("suggestions = %+v", body.Suggestions)
	}
	if len(body.Warnings) != 1 || body.Warnings[0].Prompts != 2 || len(body.Warnings[0].Reasons) != 1 ||
		body.Warnings[0].Reasons[0].Count != 2 || body.Warnings[0].PolicyName != "PAN in uploads" {
		t.Fatalf("warnings = %+v", body.Warnings)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents/tuning?days=0", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("days=0 = %d, want 400", rec.Code)
	}
}

// The escalation state names two people: the incident's user (the subject)
// and their manager. Both follow the pseudonym rule every list follows.
func TestEscalationStateFollowsThePseudonymRule(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := context.Background()
	id, _ := seedIncident(t, f, f.tenantA, nil) // the subject is priya@alpha.example
	base := "/api/v1/incidents/" + id.String()
	priya, err := f.env.DB.CreateUser(ctx, store.User{TenantID: f.tenantA.ID, Email: "priya@alpha.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	state := func(token string) map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, base+"/escalation", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s escalation = %d %s", token, rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}

	// No manager yet: the reason names the subject.
	f.pseudonymsOnOnePerson(t)
	pseudonym := f.incidentRow(t, "token-a-analyst", id)["user_ref"].(string)
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		st := state(token)
		if st["subject"] != pseudonym || st["user_pseudonymous"] != true ||
			!strings.Contains(st["reason"].(string), pseudonym) || strings.Contains(st["reason"].(string), "priya") {
			t.Errorf("%s, no manager, pseudonyms on = %v; want the incident's pseudonym %q", token, st, pseudonym)
		}
	}
	if rec := f.postJSON(t, base+"/escalate", "token-a-analyst", map[string]any{}); rec.Code != http.StatusConflict ||
		strings.Contains(rec.Body.String(), "priya") {
		t.Errorf("escalate with no manager = %d %s; want 409 without the name", rec.Code, rec.Body)
	}
	if st := state("token-a-owner"); st["subject"] != "priya@alpha.example" || st["user_pseudonymous"] != nil ||
		!strings.Contains(st["reason"].(string), "priya@alpha.example") {
		t.Errorf("owner, no manager = %v; want the recorded subject", st)
	}

	if _, err := f.env.DB.SetUserManager(ctx, f.tenantA.ID, priya.ID, "meera@alpha.example"); err != nil {
		t.Fatal(err)
	}
	// Roles without people.identify see pseudonyms for both people.
	var managerPseudonym string
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		st := state(token)
		manager, _ := st["manager"].(string)
		if st["available"] != true || st["subject"] != pseudonym || !pseudonymShape.MatchString(manager) ||
			manager == pseudonym || st["user_pseudonymous"] != true {
			t.Errorf("%s, pseudonyms on = %v; want pseudonyms for subject and manager", token, st)
		}
		if managerPseudonym == "" {
			managerPseudonym = manager
		} else if manager != managerPseudonym {
			t.Errorf("the manager is %q to %s and %q to another role", manager, token, managerPseudonym)
		}
	}
	// The owner holds people.identify.
	if st := state("token-a-owner"); st["subject"] != "priya@alpha.example" || st["manager"] != "meera@alpha.example" ||
		st["user_pseudonymous"] != nil {
		t.Errorf("owner, pseudonyms on = %v; want the recorded people", st)
	}

	// Escalating still emails the real manager; the analyst is told the
	// pseudonym.
	rec := f.postJSON(t, base+"/escalate", "token-a-analyst", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("escalate = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["manager"]; got != managerPseudonym {
		t.Errorf("escalate response manager = %v, want %q", got, managerPseudonym)
	}
	if mail, _ := f.mailer.last(); mail.To != "meera@alpha.example" {
		t.Errorf("email went to %q", mail.To)
	}

	// Opening the case shows its people, as it shows its user.
	if rec := f.postJSON(t, base+"/reveal", "token-a-analyst", nil); rec.Code != http.StatusOK {
		t.Fatalf("reveal = %d %s", rec.Code, rec.Body)
	}
	if st := state("token-a-auditor"); st["subject"] != "priya@alpha.example" || st["manager"] != "meera@alpha.example" ||
		st["user_pseudonymous"] != nil {
		t.Errorf("opened case = %v; want the recorded people", st)
	}

	// Pseudonyms off: everyone sees what was recorded, as before.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner", map[string]any{"pseudonymise_users": false}); rec.Code != http.StatusOK {
		t.Fatalf("pseudonyms off = %d %s", rec.Code, rec.Body)
	}
	second, _ := seedIncident(t, f, f.tenantA, nil)
	base = "/api/v1/incidents/" + second.String()
	for _, token := range []string{"token-a-owner", "token-a", "token-a-analyst", "token-a-auditor"} {
		if st := state(token); st["subject"] != "priya@alpha.example" || st["manager"] != "meera@alpha.example" ||
			st["user_pseudonymous"] != nil {
			t.Errorf("%s, pseudonyms off = %v; want the recorded people", token, st)
		}
	}
}

// The queue pages on the server and says how many match, so the console can
// show "the first N of M" and load more rather than stopping silently at 500
// (I-4).
func TestIncidentListPagesAndCountsTheQueue(t *testing.T) {
	f := newFixture(t)
	ids := make([]uuid.UUID, 3)
	for i := range ids {
		ids[i], _ = seedIncident(t, f, f.tenantA, nil)
	}
	if rec := f.postJSON(t, "/api/v1/incidents/"+ids[2].String()+"/resolve", "token-a-analyst",
		map[string]any{"resolution": "true_positive"}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body)
	}

	seen := map[string]bool{}
	for offset := range 2 {
		rec := f.do(t, http.MethodGet, "/api/v1/incidents?status=open&limit=1&offset="+strconv.Itoa(offset), "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d = %d %s", offset, rec.Code, rec.Body)
		}
		body := decode(t, rec.Body)
		rows := body["incidents"].([]any)
		if len(rows) != 1 {
			t.Fatalf("page %d has %d rows, want 1", offset, len(rows))
		}
		row := rows[0].(map[string]any)
		if row["status"] == "resolved" {
			t.Fatalf("status=open listed a resolved incident")
		}
		seen[row["id"].(string)] = true
		queue := body["queue"].(map[string]any)
		if queue["matching"] != float64(2) || queue["unassigned"] != float64(2) {
			t.Fatalf("queue = %v, want 2 matching and 2 unassigned", queue)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("two pages repeated a row: %v", seen)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/incidents?status=open&offset=2", "token-a")
	if rows := decode(t, rec.Body)["incidents"].([]any); len(rows) != 0 {
		t.Fatalf("past the end = %d rows, want 0", len(rows))
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents?offset=-1", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative offset = %d, want 400", rec.Code)
	}
	all := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents", "token-a").Body)
	if all["queue"].(map[string]any)["matching"] != float64(3) {
		t.Fatalf("all matching = %v, want 3", all["queue"])
	}
}
