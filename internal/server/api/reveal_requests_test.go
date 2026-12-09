package api_test

import (
	"context"
	"net/http"
	"testing"
)

// PRD 38: with pseudonyms on, seeing who a case is about takes two people.
// One asks with a reason, a different one approves, the name shows for the
// reveal window and then hides again, and every act is in the audit log.

func TestFourEyesIsOnByDefaultWithPseudonyms(t *testing.T) {
	f := adaptiveFixture(t)
	f.pseudonymsOn(t)
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/privacy", "token-a-analyst").Body)
	if body["reveal_requires_approval"] != true || body["reveal_window_hours"] != float64(24) {
		t.Fatalf("privacy = %v, want four-eyes on, 24 hours", body)
	}
	// Only an owner may switch it off: off lets one analyst see a name.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a",
		map[string]any{"reveal_requires_approval": false}); rec.Code != http.StatusForbidden {
		t.Errorf("admin switching four-eyes off = %d, want 403", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner",
		map[string]any{"reveal_window_hours": 0}); rec.Code != http.StatusBadRequest {
		t.Errorf("a zero window = %d, want 400", rec.Code)
	}
	// Switching other settings leaves it as it was.
	f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a", map[string]any{"coaching_enabled": false})
	if decode(t, f.do(t, http.MethodGet, "/api/v1/privacy", "token-a").Body)["reveal_requires_approval"] != true {
		t.Error("changing coaching switched four-eyes off")
	}
}

func TestARevealNeedsASecondPersonAndLastsTheWindow(t *testing.T) {
	f := adaptiveFixture(t)
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	f.pseudonymsOn(t)
	analyst, err := f.env.DB.UserByEmail(t.Context(), f.tenantA.ID, "analyst@alpha.example")
	if err != nil {
		t.Fatal(err)
	}

	// One person cannot see the name: not by opening, not by assigning, not
	// by being the owner.
	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/reveal", "token-a-analyst", nil)
	if rec.Code != http.StatusConflict || decode(t, rec.Body)["requires_approval"] != true {
		t.Fatalf("one-person reveal = %d %s, want 409", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/assign", "token-a",
		map[string]any{"assigned_to": analyst.ID}); rec.Code != http.StatusOK {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body)
	}
	for _, token := range []string{"token-a-analyst", "token-a-owner"} {
		if got := f.incidentRow(t, token, incidentID)["user_ref"].(string); !pseudonymShape.MatchString(got) {
			t.Errorf("%s sees %q before any approval", token, got)
		}
	}

	// Asking takes a reason.
	path := "/api/v1/incidents/" + incidentID.String() + "/reveal-requests"
	if rec := f.postJSON(t, path, "token-a-analyst", map[string]any{"reason": "why"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a three-letter reason = %d, want 400", rec.Code)
	}
	rec = f.postJSON(t, path, "token-a-analyst", map[string]any{"reason": "Need to contact the employee's manager about repeated USB copies"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	req := decode(t, rec.Body)
	requestID := req["id"].(string)
	if req["mine"] != true || req["can_decide"] != false || req["status"] != "pending" {
		t.Errorf("request as the asker sees it = %v", req)
	}
	if rec := f.postJSON(t, path, "token-a", map[string]any{"reason": "A second request for the same case"}); rec.Code != http.StatusConflict {
		t.Errorf("a second pending request = %d, want 409", rec.Code)
	}
	// An auditor cannot ask.
	if rec := f.postJSON(t, path, "token-a-auditor", map[string]any{"reason": "Auditors do not triage cases"}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor request = %d, want 403", rec.Code)
	}

	// The asker cannot approve their own request.
	approve := "/api/v1/reveal-requests/" + requestID + "/approve"
	if rec := f.postJSON(t, approve, "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("self-approval = %d %s, want 403", rec.Code, rec.Body)
	}
	if got := f.incidentRow(t, "token-a-analyst", incidentID)["user_ref"].(string); !pseudonymShape.MatchString(got) {
		t.Fatalf("a self-approval attempt showed %q", got)
	}

	// A different person sees it is theirs to decide, and approves.
	list := decode(t, f.do(t, http.MethodGet, path, "token-a").Body)
	reqs := list["requests"].([]any)
	if list["requires_approval"] != true || len(reqs) != 1 || reqs[0].(map[string]any)["can_decide"] != true {
		t.Fatalf("the approver's view = %v", list)
	}
	pending := decode(t, f.do(t, http.MethodGet, "/api/v1/reveal-requests", "token-a").Body)["requests"].([]any)
	if len(pending) != 1 {
		t.Errorf("pending across the workspace = %d, want 1", len(pending))
	}
	rec = f.postJSON(t, approve, "token-a", map[string]any{"note": "Agreed: manager follow-up"})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["user_ref"] != "priya@alpha.example" {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if got := f.incidentRow(t, "token-a-analyst", incidentID); got["user_ref"] != "priya@alpha.example" || got["identity_revealed"] != true {
		t.Errorf("after approval the analyst sees %v", got)
	}
	if ev := f.eventRow(t, "token-a-analyst", "?incident_id="+incidentID.String()); ev["actor_user"] != "priya@alpha.example" {
		t.Errorf("after approval the case's event shows %v", ev["actor_user"])
	}
	if rec := f.postJSON(t, approve, "token-a-owner", nil); rec.Code != http.StatusConflict {
		t.Errorf("deciding twice = %d, want 409", rec.Code)
	}

	// Both acts are audited, and the approval as the reveal it is.
	for action, want := range map[string]int{
		"incident.identity_reveal_request": 1, "incident.identity_reveal_approve": 1,
		"incident.identity_reveal": 1, "incident.identity_reveal_refused": 2,
	} {
		if got := len(f.auditActions(t, f.tenantA.ID, action)); got != want {
			t.Errorf("%s audited %d times, want %d", action, got, want)
		}
	}

	// When the window ends, the name is hidden again.
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update identity_reveal_requests set reveal_until = now() - interval '1 minute' where id = $1`, requestID); err != nil {
		t.Fatal(err)
	}
	if got := f.incidentRow(t, "token-a-analyst", incidentID)["user_ref"].(string); !pseudonymShape.MatchString(got) {
		t.Errorf("after the window the analyst sees %q", got)
	}
}

func TestARevealRequestCanBeDeniedWithdrawnOrLapse(t *testing.T) {
	f := adaptiveFixture(t)
	denied, _ := seedIncident(t, f, f.tenantA, nil)
	withdrawn, _ := seedIncident(t, f, f.tenantA, nil)
	lapsed, _ := seedIncident(t, f, f.tenantA, nil)
	f.pseudonymsOn(t)
	ask := func(id string) string {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/incidents/"+id+"/reveal-requests", "token-a-analyst",
			map[string]any{"reason": "Investigating a pattern of uploads"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("request = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["id"].(string)
	}

	d := ask(denied.String())
	if rec := f.postJSON(t, "/api/v1/reveal-requests/"+d+"/deny", "token-a", map[string]any{"note": "Not enough to go on"}); rec.Code != http.StatusOK {
		t.Fatalf("deny = %d %s", rec.Code, rec.Body)
	}
	if got := f.incidentRow(t, "token-a-analyst", denied)["user_ref"].(string); !pseudonymShape.MatchString(got) {
		t.Errorf("a denied case shows %q", got)
	}

	w := ask(withdrawn.String())
	if rec := f.postJSON(t, "/api/v1/reveal-requests/"+w+"/cancel", "token-a", nil); rec.Code != http.StatusForbidden {
		t.Errorf("someone else withdrawing = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/reveal-requests/"+w+"/cancel", "token-a-analyst", nil); rec.Code != http.StatusOK {
		t.Errorf("withdraw = %d %s", rec.Code, rec.Body)
	}

	l := ask(lapsed.String())
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`update identity_reveal_requests set expires_at = now() - interval '1 minute' where id = $1`, l); err != nil {
		t.Fatal(err)
	}
	if rec := f.postJSON(t, "/api/v1/reveal-requests/"+l+"/approve", "token-a", nil); rec.Code != http.StatusConflict {
		t.Errorf("approving a lapsed request = %d, want 409", rec.Code)
	}
	// A lapsed request does not stop the next one.
	ask(lapsed.String())

	for action, want := range map[string]int{
		"incident.identity_reveal_deny": 1, "incident.identity_reveal_cancel": 1,
		"incident.identity_reveal_expired": 1, "incident.identity_reveal": 0,
	} {
		if got := len(f.auditActions(t, f.tenantA.ID, action)); got != want {
			t.Errorf("%s audited %d times, want %d", action, got, want)
		}
	}
	// Tenant B cannot see or decide tenant A's requests.
	if rec := f.postJSON(t, "/api/v1/reveal-requests/"+l+"/deny", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant deny = %d, want 404", rec.Code)
	}
}
