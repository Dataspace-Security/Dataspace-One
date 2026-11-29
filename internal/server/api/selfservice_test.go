package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Employee self-service (GA17/GA18): the employee role, its default-deny
// gate, and the self-scoped endpoints My activity reads. The property that
// matters most is isolation: an employee sees only their OWN data -- not a
// colleague's in the same workspace, not a namesake's in another.

const (
	empA     = "vikram.p@alpha.example"
	empOther = "neha.s@alpha.example"
)

// selfServiceFixture is the ordinary fixture plus three employee tokens:
// "token-emp" (vikram.p in tenant A), "token-emp-other" (neha.s in tenant A)
// and "token-emp-b" (an account in tenant B with vikram.p's very address).
type selfServiceFixture struct {
	*fixture
	empID    uuid.UUID
	deviceB  uuid.UUID
	verifier stubVerifier
}

func newSelfServiceFixture(t *testing.T) *selfServiceFixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	ctx := context.Background()

	add := func(token string, tenant store.Tenant, email string) uuid.UUID {
		u, err := f.env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: email, Role: "employee"})
		if err != nil {
			t.Fatalf("create employee %s: %v", email, err)
		}
		verifier[token] = tenancy.Principal{UserID: u.ID, TenantID: tenant.ID, Email: email, Role: "employee"}
		return u.ID
	}
	empID := add("token-emp", f.tenantA, empA)
	add("token-emp-other", f.tenantA, empOther)
	add("token-emp-b", f.tenantB, empA)

	devices, err := f.env.DB.ListDevices(ctx, f.tenantB.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device in tenant B: %v", err)
	}
	return &selfServiceFixture{fixture: f, empID: empID, deviceB: devices[0].ID, verifier: verifier}
}

func (f *selfServiceFixture) requestFor(t *testing.T, tenant store.Tenant, device uuid.UUID, key, actor string) store.ApprovalRequest {
	t.Helper()
	req, err := f.env.DB.CreateApprovalRequest(context.Background(), tenant.ID, device,
		key, "browser_upload", actor, "customer-master.csv to drive.google.com")
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	return req
}

func TestEmployeeRoleCanBeInvitedButNotGivenToAnAPIKey(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/invitations", "token-a", map[string]any{
		"emails": []string{"new.hire@alpha.example"}, "role": "employee",
	})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("invite as employee = %d %s", rec.Code, rec.Body)
	}
	rec = f.postJSON(t, "/api/v1/service-accounts", "token-a", map[string]any{
		"name": "bot", "role": "employee",
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("service account as employee = %d, want 400 (%s)", rec.Code, rec.Body)
	}
}

// TestEmployeeIsRefusedEverythingButSelfService: the gate is default-deny,
// so the fleet-wide reads a console analyst may make -- and an endpoint
// gated on nothing but tenancy -- all answer 403 to an employee.
func TestEmployeeIsRefusedEverythingButSelfService(t *testing.T) {
	f := newSelfServiceFixture(t)
	for _, path := range []string{
		"/api/v1/events", "/api/v1/devices", "/api/v1/incidents", "/api/v1/policies",
		"/api/v1/approvals/decided", "/api/v1/me/audit", "/api/v1/notice",
		"/api/v1/notice/translations", "/api/v1/workspaces", "/api/v1/account",
	} {
		if rec := f.do(t, http.MethodGet, path, "token-emp"); rec.Code != http.StatusForbidden {
			t.Errorf("employee GET %s = %d, want 403", path, rec.Code)
		}
	}
	for _, path := range []string{
		"/api/v1/me/events", "/api/v1/me/summary", "/api/v1/me/policies", "/api/v1/me/notice",
	} {
		if rec := f.do(t, http.MethodGet, path, "token-emp"); rec.Code != http.StatusOK {
			t.Errorf("employee GET %s = %d, want 200 (%s)", path, rec.Code, rec.Body)
		}
	}
	// A write outside the allow-list, even one a handler would refuse anyway.
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice/translations/hi", "token-emp", map[string]any{"body": "x"})
	if rec.Code != http.StatusForbidden {
		t.Errorf("employee PUT translation = %d, want 403", rec.Code)
	}
	// Console roles still reach their pages: the gate names one role only.
	if rec := f.do(t, http.MethodGet, "/api/v1/events", "token-a-analyst"); rec.Code != http.StatusOK {
		t.Errorf("analyst GET /events = %d, want 200", rec.Code)
	}
}

type summaryBody struct {
	Organisation string `json:"organisation"`
	Devices      []struct {
		ID       string `json:"id"`
		Hostname string `json:"hostname"`
	} `json:"devices"`
	Requests []struct {
		ID        string `json:"id"`
		ActorUser string `json:"actor_user"`
		Status    string `json:"status"`
		Details   []struct {
			Body string `json:"body"`
		} `json:"details"`
	} `json:"requests"`
}

func (f *selfServiceFixture) summary(t *testing.T, token string) summaryBody {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/me/summary", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d %s", rec.Code, rec.Body)
	}
	var out summaryBody
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMySummaryShowsOnlyTheCallersOwnDevicesAndRequests(t *testing.T) {
	f := newSelfServiceFixture(t)
	devA := f.firstDevice(t)
	mine := f.requestFor(t, f.tenantA, devA, "mine", empA)
	f.requestFor(t, f.tenantA, devA, "colleague", empOther)
	f.requestFor(t, f.tenantB, f.deviceB, "namesake", empA)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "emp-1", Verdict: "warn", Channel: "browser_upload", Operation: "upload",
		ActorUser: empA, OccurredAt: time.Now().Add(-time.Hour),
	})

	got := f.summary(t, "token-emp")
	if len(got.Requests) != 1 || got.Requests[0].ID != mine.ID.String() {
		t.Fatalf("requests = %+v, want only the caller's own %s", got.Requests, mine.ID)
	}
	if got.Requests[0].Status != "pending" {
		t.Errorf("status = %q", got.Requests[0].Status)
	}
	if len(got.Devices) != 1 || got.Devices[0].Hostname != "alpha-laptop" {
		t.Errorf("devices = %+v, want alpha-laptop only", got.Devices)
	}
	if got.Organisation == "" {
		t.Error("organisation is empty")
	}

	// The namesake in tenant B sees tenant B's request and device only.
	b := f.summary(t, "token-emp-b")
	if len(b.Requests) != 1 || b.Requests[0].ID == mine.ID.String() {
		t.Errorf("tenant B requests = %+v, want only tenant B's own", b.Requests)
	}
	for _, d := range b.Devices {
		if d.Hostname == "alpha-laptop" {
			t.Errorf("tenant B saw tenant A's device")
		}
	}

	// A colleague on the same machine sees their own request, not vikram.p's.
	other := f.summary(t, "token-emp-other")
	if len(other.Requests) != 1 || other.Requests[0].ID == mine.ID.String() ||
		other.Requests[0].ActorUser != empOther {
		t.Errorf("colleague requests = %+v, want only their own", other.Requests)
	}
}

func TestWithdrawMyRequestIsOwnPendingOnlyAndAudited(t *testing.T) {
	f := newSelfServiceFixture(t)
	devA := f.firstDevice(t)
	mine := f.requestFor(t, f.tenantA, devA, "w-mine", empA)
	theirs := f.requestFor(t, f.tenantA, devA, "w-theirs", empOther)
	namesake := f.requestFor(t, f.tenantB, f.deviceB, "w-namesake", empA)

	path := func(id uuid.UUID) string { return "/api/v1/me/requests/" + id.String() + "/withdraw" }

	// Someone else's request, and another tenant's: 404, never touched.
	if rec := f.postJSON(t, path(theirs.ID), "token-emp", nil); rec.Code != http.StatusNotFound {
		t.Errorf("withdraw a colleague's = %d, want 404", rec.Code)
	}
	if rec := f.postJSON(t, path(namesake.ID), "token-emp", nil); rec.Code != http.StatusNotFound {
		t.Errorf("withdraw another tenant's = %d, want 404", rec.Code)
	}
	if rec := f.postJSON(t, path(mine.ID), "token-emp-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B withdrawing tenant A's = %d, want 404", rec.Code)
	}

	rec := f.postJSON(t, path(mine.ID), "token-emp", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("withdraw own = %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, path(mine.ID), "token-emp", nil); rec.Code != http.StatusConflict {
		t.Errorf("withdraw twice = %d, want 409", rec.Code)
	}

	got, err := f.env.DB.GetApprovalRequest(context.Background(), f.tenantA.ID, mine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalWithdrawn || got.DecidedAt == nil || got.DecidedBy == nil || *got.DecidedBy != f.empID {
		t.Errorf("after withdraw: status %q decided_at %v decided_by %v", got.Status, got.DecidedAt, got.DecidedBy)
	}
	for _, id := range []uuid.UUID{theirs.ID} {
		r, _ := f.env.DB.GetApprovalRequest(context.Background(), f.tenantA.ID, id)
		if r.Status != "pending" {
			t.Errorf("colleague's request changed to %q", r.Status)
		}
	}
	if r, _ := f.env.DB.GetApprovalRequest(context.Background(), f.tenantB.ID, namesake.ID); r.Status != "pending" {
		t.Errorf("tenant B's request changed to %q", r.Status)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "approval.withdraw")); n != 1 {
		t.Errorf("approval.withdraw audit entries = %d, want 1", n)
	}
	// The security team's history lists it as withdrawn, not denied.
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/approvals/decided", "token-a").Body)
	found := false
	for _, row := range list["approvals"].([]any) {
		m := row.(map[string]any)
		if m["id"] == mine.ID.String() {
			found = true
			if m["status"] != "withdrawn" {
				t.Errorf("decided list status = %v, want withdrawn", m["status"])
			}
		}
	}
	if !found {
		t.Error("withdrawn request missing from the decided list")
	}
}

func TestAddMyRequestDetailsReachTheApprover(t *testing.T) {
	f := newSelfServiceFixture(t)
	devA := f.firstDevice(t)
	mine := f.requestFor(t, f.tenantA, devA, "d-mine", empA)
	theirs := f.requestFor(t, f.tenantA, devA, "d-theirs", empOther)
	path := func(id uuid.UUID) string { return "/api/v1/me/requests/" + id.String() + "/details" }

	for _, tc := range []struct {
		body any
		want int
	}{
		{map[string]any{"text": "  "}, http.StatusBadRequest},
		{map[string]any{"text": strings.Repeat("x", 1001)}, http.StatusBadRequest},
	} {
		if rec := f.postJSON(t, path(mine.ID), "token-emp", tc.body); rec.Code != tc.want {
			t.Errorf("details %v = %d, want %d", tc.body, rec.Code, tc.want)
		}
	}
	if rec := f.postJSON(t, path(theirs.ID), "token-emp", map[string]any{"text": "hi"}); rec.Code != http.StatusNotFound {
		t.Errorf("details on a colleague's = %d, want 404", rec.Code)
	}
	if rec := f.postJSON(t, path(mine.ID), "token-emp-b", map[string]any{"text": "hi"}); rec.Code != http.StatusNotFound {
		t.Errorf("details from tenant B = %d, want 404", rec.Code)
	}
	rec := f.postJSON(t, path(mine.ID), "token-emp", map[string]any{"text": "The auditor is Deloitte; Q3 extract only."})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add details = %d %s", rec.Code, rec.Body)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "approval.details_add")); n != 1 {
		t.Errorf("approval.details_add audit entries = %d, want 1", n)
	}

	// The approver's queue carries it beside the request.
	queue := decode(t, f.do(t, http.MethodGet, "/api/v1/approvals", "token-a").Body)
	for _, row := range queue["approvals"].([]any) {
		m := row.(map[string]any)
		details, _ := m["details"].([]any)
		switch m["id"] {
		case mine.ID.String():
			if len(details) != 1 || details[0].(map[string]any)["body"] != "The auditor is Deloitte; Q3 extract only." {
				t.Errorf("queue details = %v", m["details"])
			}
		case theirs.ID.String():
			if len(details) != 0 {
				t.Errorf("colleague's request picked up a note: %v", details)
			}
		}
	}
	// And the requester's own summary.
	got := f.summary(t, "token-emp")
	if len(got.Requests) != 1 || len(got.Requests[0].Details) != 1 {
		t.Errorf("summary details = %+v", got.Requests)
	}

	// Once decided, nothing more can be added.
	if err := f.env.DB.DecideApprovalRequest(context.Background(), f.tenantA.ID, mine.ID, false, f.empID, ""); err != nil {
		t.Fatal(err)
	}
	if rec := f.postJSON(t, path(mine.ID), "token-emp", map[string]any{"text": "more"}); rec.Code != http.StatusConflict {
		t.Errorf("details after decision = %d, want 409", rec.Code)
	}
}

func TestMyPoliciesListsWorkspaceWideAndMatchedRulesWithExplanations(t *testing.T) {
	f := newSelfServiceFixture(t)
	wide := f.policyWith(t, "Customer records to personal cloud", "justify")
	// A rule scoped to named people: listed only once it has matched them.
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Finance only", "severity": "high", "eval_order": 20, "enabled": true,
		"document": map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"browser_upload"}},
				map[string]any{"subject": map[string]any{"users": []string{"cfo@alpha.example"}}},
			}},
			"action": map[string]any{"verdict": "warn"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create scoped policy: %d %s", rec.Code, rec.Body)
	}
	scoped := decode(t, rec.Body)["ID"].(string)

	names := func(token string) map[string]map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/me/policies", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("me/policies = %d %s", rec.Code, rec.Body)
		}
		out := map[string]map[string]any{}
		body := decode(t, rec.Body)
		if _, ok := body["fleet_mode"].(string); !ok {
			t.Errorf("me/policies has no fleet_mode word: %v", body["fleet_mode"])
		}
		for _, row := range body["policies"].([]any) {
			m := row.(map[string]any)
			out[m["name"].(string)] = m
		}
		return out
	}
	got := names("token-emp")
	if got["Customer records to personal cloud"]["applies_to"] != "everyone" {
		t.Errorf("workspace-wide rule = %v", got["Customer records to personal cloud"])
	}
	if _, listed := got["Finance only"]; listed {
		t.Error("a person-scoped rule that never matched was listed as applying")
	}

	scopedID := uuid.MustParse(scoped)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "fin-1", Verdict: "warn", Channel: "browser_upload", Operation: "upload",
		ActorUser: empA, OccurredAt: time.Now().Add(-time.Hour), PolicyID: &scopedID,
	})
	got = names("token-emp")
	if got["Finance only"]["applies_to"] != "you" || got["Finance only"]["matched_you"] != float64(1) {
		t.Errorf("matched scoped rule = %v", got["Finance only"])
	}
	// A colleague it never matched still does not see it.
	if _, listed := names("token-emp-other")["Finance only"]; listed {
		t.Error("the scoped rule leaked to a colleague it never matched")
	}

	// Explanations: written with policy.publish, audited, shown to employees.
	exPath := "/api/v1/policies/" + wide + "/employee-explanation"
	body := map[string]any{"body": "Personal accounts are outside the company's control."}
	if rec := f.sendJSON(t, http.MethodPut, exPath, "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst PUT explanation = %d, want 403", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, exPath, "token-b", body); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B PUT tenant A's explanation = %d, want 404", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, exPath, "token-a", body); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT explanation = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, exPath, "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor GET explanation = %d", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "policy.explanation_update")); n != 1 {
		t.Errorf("policy.explanation_update audit entries = %d, want 1", n)
	}
	if e := names("token-emp")["Customer records to personal cloud"]["explanation"]; e != body["body"] {
		t.Errorf("explanation shown = %v", e)
	}
	if got := names("token-emp-b"); len(got) != 0 {
		t.Errorf("tenant B employee saw tenant A's policies: %v", got)
	}
}

func TestNoticeTranslationsAreAdminWrittenAndShownOncePublished(t *testing.T) {
	f := newSelfServiceFixture(t)
	hindi := "DSS ONE कंपनी के उपकरणों पर ग्राहक डेटा की सुरक्षा करता है।"

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice/translations/xx", "token-a", map[string]any{"body": "x"}); rec.Code != http.StatusBadRequest {
		t.Errorf("unsupported language = %d, want 400", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice/translations/hi", "token-a-analyst", map[string]any{"body": hindi}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst PUT = %d, want 403", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice/translations/hi", "token-a", map[string]any{"body": hindi}); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT = %d %s", rec.Code, rec.Body)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "notice.translation_update")); n != 1 {
		t.Errorf("notice.translation_update audit entries = %d, want 1", n)
	}

	notice := func(token string) map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/me/notice", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("me/notice = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}
	if ts := notice("token-emp")["translations"].([]any); len(ts) != 0 {
		t.Errorf("translations shown before publishing: %v", ts)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice", "token-a", map[string]any{
		"published": true, "contact_email": "security@alpha.example",
	}); rec.Code != http.StatusOK {
		t.Fatalf("publish notice = %d %s", rec.Code, rec.Body)
	}
	got := notice("token-emp")
	ts := got["translations"].([]any)
	if got["published"] != true || len(ts) != 1 || ts[0].(map[string]any)["body"] != hindi ||
		ts[0].(map[string]any)["label"] != "हिन्दी" {
		t.Errorf("published notice = %v", got)
	}
	if got["contact_email"] != "security@alpha.example" {
		t.Errorf("contact = %v", got["contact_email"])
	}
	if b := notice("token-emp-b"); b["published"] == true || len(b["translations"].([]any)) != 0 {
		t.Errorf("tenant B saw tenant A's notice: %v", b)
	}
}

// TestWithdrawnExceptionIsNotToldToTheDeviceAsADecline: the agent words
// every exception outcome but "approved" as "your request was declined",
// so a withdrawal must not reach the device's decisions list at all.
func TestWithdrawnExceptionIsNotToldToTheDeviceAsADecline(t *testing.T) {
	f := newSelfServiceFixture(t)
	u, err := f.env.DB.CreateUser(context.Background(), store.User{
		TenantID: f.tenantA.ID, Email: "alice@alpha.example", Role: "employee",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.verifier["token-alice"] = tenancy.Principal{UserID: u.ID, TenantID: f.tenantA.ID, Email: u.Email, Role: "employee"}

	policyID := uuid.MustParse(f.policyWith(t, "Customer records to personal cloud", "justify"))
	req := f.fileException(t, "exc-withdraw", "1h", policyID)
	rec := f.postJSON(t, "/api/v1/me/requests/"+req.ID.String()+"/withdraw", "token-alice", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("withdraw = %d %s", rec.Code, rec.Body)
	}
	doc := f.document(t, f.firstDevice(t))
	for _, d := range doc.Decisions {
		if d.ApprovalID == req.ID.String() {
			t.Errorf("withdrawn request reached the device as a decision: %+v", d)
		}
	}
}

// gaps security M2: an employee's withdraw and add-details rows used to
// carry their address beside the request id, so an admin or auditor without
// people.identify could read the person behind the Requests queue's
// pseudonym straight off the Audit log.
func TestRequesterWritesDoNotNameThePersonInTheAuditLog(t *testing.T) {
	f := newSelfServiceFixture(t)
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	f.verifier["token-a-owner"] = tenancy.Principal{UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner"}
	f.pseudonymsOn(t)
	devA := f.firstDevice(t)
	withdrawn := f.requestFor(t, f.tenantA, devA, "m2-withdraw", empA)
	detailed := f.requestFor(t, f.tenantA, devA, "m2-details", empA)

	if rec := f.accountJSON(t, http.MethodPost, "/api/v1/me/requests/"+detailed.ID.String()+"/details", "token-emp",
		map[string]any{"text": "it is the signed contract"}, map[string]string{"User-Agent": "VikramLaptop/1.0"}); rec.Code != http.StatusCreated {
		t.Fatalf("add details = %d %s", rec.Code, rec.Body)
	}
	if rec := f.accountJSON(t, http.MethodPost, "/api/v1/me/requests/"+withdrawn.ID.String()+"/withdraw", "token-emp",
		nil, map[string]string{"User-Agent": "VikramLaptop/1.0"}); rec.Code != http.StatusOK {
		t.Fatalf("withdraw = %d %s", rec.Code, rec.Body)
	}

	for _, tc := range []struct{ action, target string }{
		{"approval.withdraw", withdrawn.ID.String()},
		{"approval.details_add", detailed.ID.String()},
	} {
		rows := f.auditActions(t, f.tenantA.ID, tc.action)
		if len(rows) != 1 {
			t.Fatalf("%s rows = %d, want 1", tc.action, len(rows))
		}
		e := rows[0]
		if e.ActorEmail != "requester" || e.TargetID != tc.target || e.ActorRole != "employee" {
			t.Errorf("%s: actor %q role %q target %q", tc.action, e.ActorEmail, e.ActorRole, e.TargetID)
		}
		if e.IP != "" || e.UserAgent != "" {
			t.Errorf("%s: the row carries the address %q and client %q the person acted from", tc.action, e.IP, e.UserAgent)
		}
		if e.ActorID == nil || *e.ActorID != f.empID {
			t.Errorf("%s: actor id %v, want the employee's account kept for the record", tc.action, e.ActorID)
		}
	}

	// Neither the Audit log nor its export names the person to an admin.
	for _, path := range []string{"/api/v1/audit?limit=200", "/api/v1/audit/export.csv"} {
		rec := f.do(t, http.MethodGet, path, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), empA) || strings.Contains(rec.Body.String(), "VikramLaptop") {
			t.Errorf("%s reveals the pseudonymised requester", path)
		}
	}
}
