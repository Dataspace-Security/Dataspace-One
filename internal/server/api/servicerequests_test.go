package api_test

import (
	"net/http"
	"testing"
)

// PRD 40: the self-service portal's requests. The employee files, tracks
// and withdraws their own; the security team decides; nobody decides their
// own; nobody sees anyone else's.
func TestServiceRequestsAreSelfScopedAndDecidedByAnotherPerson(t *testing.T) {
	f := newSelfServiceFixture(t)

	portal := decode(t, f.do(t, http.MethodGet, "/api/v1/me/portal", "token-emp").Body)
	if portal["show_own_events"] != true || len(portal["languages"].([]any)) != 8 {
		t.Fatalf("portal = %v", portal)
	}

	bad := []map[string]any{
		{"kind": "root_access", "subject": "x", "justification": "because I want it"},
		{"kind": "usb_access", "subject": "", "justification": "because I want it"},
		{"kind": "usb_access", "subject": "SanDisk", "justification": "short"},
		{"kind": "usb_access", "subject": "SanDisk", "justification": "for the audit team", "duration": "forever"},
	}
	for _, b := range bad {
		if rec := f.send(t, http.MethodPost, "/api/v1/me/service-requests", "token-emp", b); rec.Code != http.StatusBadRequest {
			t.Errorf("%v = %d", b, rec.Code)
		}
	}

	rec := f.send(t, http.MethodPost, "/api/v1/me/service-requests", "token-emp", map[string]any{
		"kind": "usb_access", "subject": "SanDisk 64 GB, serial 4C53", "justification": "copying audit evidence for the RBI inspection",
		"duration": "7d", "language": "mr", "source_ref": "evt-123",
		// A requester in the body is ignored: the session is the requester.
		"requester_email": "someone.else@alpha.example",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	created := decode(t, rec.Body)
	id := created["id"].(string)
	if created["requester_email"] != empA || created["language"] != "mr" || created["status"] != "pending" {
		t.Fatalf("created = %v", created)
	}

	// Another employee neither sees it nor can withdraw it.
	other := decode(t, f.do(t, http.MethodGet, "/api/v1/me/service-requests", "token-emp-other").Body)
	if len(other["requests"].([]any)) != 0 {
		t.Fatalf("another employee sees %v", other)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/me/service-requests/"+id+"/withdraw", "token-emp-other", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("someone else's withdraw = %d", rec.Code)
	}
	// Tenant B with the same address sees nothing.
	if b := decode(t, f.do(t, http.MethodGet, "/api/v1/me/service-requests", "token-emp-b").Body); len(b["requests"].([]any)) != 0 {
		t.Fatalf("tenant B sees %v", b)
	}
	// The employee cannot reach the queue or decide.
	if rec := f.do(t, http.MethodGet, "/api/v1/service-requests", "token-emp"); rec.Code != http.StatusForbidden {
		t.Fatalf("employee queue = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/service-requests/"+id+"/decide", "token-emp", map[string]any{"approve": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("employee decide = %d", rec.Code)
	}

	queue := decode(t, f.do(t, http.MethodGet, "/api/v1/service-requests?status=pending", "token-a-analyst").Body)
	if len(queue["requests"].([]any)) != 1 {
		t.Fatalf("queue = %v", queue)
	}
	rec = f.send(t, http.MethodPost, "/api/v1/service-requests/"+id+"/decide", "token-a-analyst", map[string]any{"approve": true, "note": "allowed for 7 days"})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["status"] != "approved" {
		t.Fatalf("decide = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/service-requests/"+id+"/decide", "token-a", map[string]any{"approve": false}); rec.Code != http.StatusConflict {
		t.Fatalf("second decision = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/me/service-requests/"+id+"/withdraw", "token-emp", nil); rec.Code != http.StatusConflict {
		t.Fatalf("withdraw after decision = %d", rec.Code)
	}
	mine := decode(t, f.do(t, http.MethodGet, "/api/v1/me/service-requests", "token-emp").Body)
	row := mine["requests"].([]any)[0].(map[string]any)
	if row["status"] != "approved" || row["decision_note"] != "allowed for 7 days" {
		t.Fatalf("my request = %v", row)
	}

	// An admin's own request cannot be decided by that admin.
	rec = f.send(t, http.MethodPost, "/api/v1/me/service-requests", "token-a", map[string]any{
		"kind": "software", "subject": "Wireshark", "justification": "network troubleshooting on the branch LAN",
	})
	own := decode(t, rec.Body)["id"].(string)
	if rec := f.send(t, http.MethodPost, "/api/v1/service-requests/"+own+"/decide", "token-a", map[string]any{"approve": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("self decision = %d", rec.Code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "service_request.decide")); n != 1 {
		t.Fatalf("decisions audited %d times", n)
	}
}

// A workspace can keep the portal to requests only: the employee then sees
// no events, and still sees their requests.
func TestServiceRequestPortalCanHideOwnEvents(t *testing.T) {
	f := newSelfServiceFixture(t)
	if rec := f.send(t, http.MethodPut, "/api/v1/self-service/settings", "token-a-analyst", map[string]any{"show_own_events": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst settings = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/self-service/settings", "token-a", map[string]any{"show_own_events": false}); rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/me/events", "token-emp").Body)
	if body["hidden"] != true || len(body["events"].([]any)) != 0 {
		t.Fatalf("events = %v", body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/me/service-requests", "token-emp"); rec.Code != http.StatusOK {
		t.Fatalf("requests = %d", rec.Code)
	}
	if p := decode(t, f.do(t, http.MethodGet, "/api/v1/me/portal", "token-emp").Body); p["show_own_events"] != false {
		t.Fatalf("portal = %v", p)
	}
}
