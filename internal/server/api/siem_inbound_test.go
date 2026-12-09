package api_test

import (
	"encoding/json"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"net/http"
	"strings"
	"testing"
)

// A SIEM posts back with a key that carries siem:inbound and nothing else:
// an alert opens an incident, the analyst's work in the SIEM lands on it,
// indicators go to app control and a destination list, and every act is
// audited as the SIEM's.
func TestSIEMInboundRoundTrip(t *testing.T) {
	f := newFixture(t)
	if rec := f.putSIEM(t, "token-a", webhook("https://siem.example.com/hook")); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("put destination = %d %s", rec.Code, rec.Body)
	}
	key, _ := f.createAPIKey(t, "token-a", "siem-in-soc", []string{"siem:inbound"}, 90)
	post := func(body map[string]any) (int, map[string]any) {
		rec := f.bearerJSON(t, http.MethodPost, "/api/v1/siem-inbound/soc", key, body)
		if rec.Code >= 500 {
			t.Fatalf("server error %d %s", rec.Code, rec.Body)
		}
		return rec.Code, decode(t, strings.NewReader(rec.Body.String()))
	}

	// An alert opens an incident; the same alert again counts on it.
	alert := map[string]any{
		"type": "alert", "external_id": "notable-42", "title": "Impossible travel for alice",
		"description": "Sign-ins from two countries within 10 minutes", "severity": "High", "user": "alice@alpha.example",
	}
	code, body := post(alert)
	if code != http.StatusCreated || body["created"] != true {
		t.Fatalf("alert = %d %v", code, body)
	}
	incident, _ := body["incident_id"].(string)
	if code, body = post(alert); code != http.StatusOK || body["created"] != false || body["incident_id"] != incident {
		t.Fatalf("repeat alert = %d %v", code, body)
	}

	// The analyst's status and comment in the SIEM land on it.
	code, body = post(map[string]any{
		"type": "incident_update", "incident_id": incident, "status": "investigating", "note": "Escalated to tier 2",
	})
	if code != http.StatusOK {
		t.Fatalf("update = %d %v", code, body)
	}
	if code, body = post(map[string]any{"type": "incident_update", "incident_id": incident, "status": "closed", "resolution": "false_positive"}); code != http.StatusOK {
		t.Fatalf("resolve = %d %v", code, body)
	}
	// "closed" is its own status now (PRD 51): resolved with the SIEM's
	// verdict, then closed, the verdict kept.
	rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+incident, "token-a")
	if !strings.Contains(rec.Body.String(), `"status":"closed"`) || !strings.Contains(rec.Body.String(), `"resolution":"false_positive"`) {
		t.Errorf("incident not resolved and closed: %s", rec.Body)
	}
	if h := f.do(t, http.MethodGet, "/api/v1/incidents/"+incident+"/status-history", "token-a"); !strings.Contains(h.Body.String(), `"actor":"SIEM (soc)"`) {
		t.Errorf("the SIEM's moves are not in the history as the SIEM's: %s", h.Body)
	}

	// Closed as a false positive with a cause, then sent again: it reopens
	// cleanly (the fp fields cleared, not a constraint violation).
	if _, err := f.env.AdminConn(t).Exec(t.Context(),
		`update incidents set fp_detector = 'credit_card', fp_cause = 'detector' where id = $1`, incident); err != nil {
		t.Fatal(err)
	}
	if code, body = post(alert); code != http.StatusOK || body["reopened"] != true {
		t.Fatalf("alert after false positive = %d %v", code, body)
	}

	// Nothing is written when any part is refused.
	if code, _ = post(map[string]any{"type": "incident_update", "incident_id": incident,
		"assignee_email": "admin@alpha.example", "status": "bogus"}); code != http.StatusBadRequest {
		t.Fatalf("bogus status = %d", code)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "incident.assign")); n != 0 {
		t.Errorf("a refused update still assigned (%d assign audits)", n)
	}
	if code, _ = post(map[string]any{"type": "incident_update", "incident_id": incident, "resolution": "false_positive"}); code != http.StatusBadRequest {
		t.Errorf("resolution without status = %d", code)
	}

	// A host the workspace has not enrolled still opens the incident.
	if code, body = post(map[string]any{"type": "alert", "external_id": "n-2", "title": "Beaconing", "hostname": "NOT-ENROLLED"}); code != http.StatusCreated {
		t.Errorf("alert for an unknown host = %d %v", code, body)
	}
	// By number, as the console shows it.
	got, err := f.env.DB.GetIncident(t.Context(), f.tenantA.ID, uuid.MustParse(incident))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ = post(map[string]any{"type": "incident_update", "incident_number": fmt.Sprintf("INC-%d", got.Number), "note": "by number"}); code != http.StatusOK {
		t.Errorf("update by number = %d", code)
	}

	// Hashes go to app control, an owner-only operations permission: refused
	// until the owner grants it to the key's account, as for any member.
	hash := strings.Repeat("ab", 32)
	if code, _ = post(map[string]any{"type": "indicators", "hashes": []string{hash}}); code != http.StatusForbidden {
		t.Fatalf("hashes without app_control.manage = %d", code)
	}
	account, err := f.env.DB.UserByEmail(t.Context(), f.tenantA.ID, "siem-in-soc@api-keys.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateRBACRole(t.Context(), store.RBACRole{
		TenantID: f.tenantA.ID, Name: "siem-ops", Description: "test", Permissions: []string{"app_control.manage"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.SetUserRBACRoles(t.Context(), f.tenantA.ID, account.ID, []string{"siem-ops"}, nil); err != nil {
		t.Fatal(err)
	}

	// Indicators: hashes into app control, domains into siem-soc.
	code, body = post(map[string]any{
		"type": "indicators", "hashes": []string{hash, strings.ToUpper(hash)}, "domains": []string{"evil.example", "EVIL.example"},
		"label": "Campaign 7",
	})
	if code != http.StatusOK {
		t.Fatalf("indicators = %d %v", code, body)
	}
	hashes, _ := body["hashes"].(map[string]any)
	if hashes["added"] != float64(1) || hashes["already_listed"] != float64(1) {
		t.Errorf("hashes = %v", hashes)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/destination-groups", "token-a")
	if !strings.Contains(rec.Body.String(), `"siem-soc"`) || !strings.Contains(rec.Body.String(), "evil.example") {
		t.Errorf("destination list missing: %s", rec.Body)
	}

	// Isolation, like app control, needs the owner's grant of device.isolate
	// and the workspace's capability switch; neither is given here.
	if code, body = post(map[string]any{"type": "action", "action": "isolate", "hostname": "nowhere", "reason": "SOAR containment playbook"}); code != http.StatusForbidden {
		t.Errorf("isolate without device.isolate = %d %v", code, body)
	}

	// Bad input and unknown destinations.
	if code, _ = post(map[string]any{"type": "indicators", "hashes": []string{"md5ish"}}); code != http.StatusBadRequest {
		t.Errorf("bad hash = %d", code)
	}
	if code, _ = post(map[string]any{"type": "nope"}); code != http.StatusBadRequest {
		t.Errorf("unknown type = %d", code)
	}
	if rec := f.bearerJSON(t, http.MethodPost, "/api/v1/siem-inbound/nowhere", key, alert); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("unknown destination = %d", rec.Code)
	}

	// A console session is refused: isolation would skip its step-up.
	if rec := f.postJSON(t, "/api/v1/siem-inbound/soc", "token-a", alert); rec.Code != http.StatusForbidden {
		t.Errorf("session posted inbound: %d", rec.Code)
	}
	// A key answers for its own destination only.
	if rec := f.putSIEM(t, "token-a", map[string]any{"name": "other", "kind": "webhook", "url": "https://siem2.example.com/hook", "secret": "s3cr3t"}); rec.Code >= 300 {
		t.Fatalf("second destination = %d %s", rec.Code, rec.Body)
	}
	if rec := f.bearerJSON(t, http.MethodPost, "/api/v1/siem-inbound/other", key, alert); rec.Code != http.StatusForbidden {
		t.Errorf("soc's key posted as other: %d", rec.Code)
	}
	// siem:inbound stands alone: it needs an Admin account, which would lift
	// any other scope on the same key.
	if rec := f.postJSON(t, "/api/v1/api-keys", "token-a", map[string]any{
		"name": "mixed", "scopes": []string{"siem:inbound", "incidents:read"}, "expires_in_days": 30,
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("mixed scopes = %d", rec.Code)
	}

	// The key reaches nothing else, and other keys do not reach this.
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents", key); rec.Code != http.StatusForbidden {
		t.Errorf("inbound key read incidents: %d", rec.Code)
	}
	reader, _ := f.createAPIKey(t, "token-a", "reader", []string{"incidents:write"}, 90)
	if rec := f.bearerJSON(t, http.MethodPost, "/api/v1/siem-inbound/soc", reader, alert); rec.Code != http.StatusForbidden {
		t.Errorf("incidents:write key posted inbound: %d", rec.Code)
	}

	// Audited as the SIEM's acts.
	for _, action := range []string{"incident.siem_alert", "incident.status", "incident.resolve", "incident.note", "app_control.rule.add", "destination_group.create"} {
		entries := f.auditActions(t, f.tenantA.ID, action)
		if len(entries) == 0 {
			t.Errorf("no %s audit", action)
			continue
		}
		var detail map[string]any
		_ = json.Unmarshal(entries[len(entries)-1].Detail, &detail)
		if detail["via"] != "siem_inbound" || detail["destination"] != "soc" {
			t.Errorf("%s detail = %v", action, entries[len(entries)-1].Detail)
		}
	}
}
