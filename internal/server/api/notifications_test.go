package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

// Notifications through the console API: every role owns its own
// preferences, feed and quiet hours; only an admin touches workspace
// routes; nothing crosses a tenant; and the handlers that change what the
// fleet does (assign, kill switch) actually notify.

func prefRow(t *testing.T, body map[string]any, kind string) map[string]any {
	t.Helper()
	for _, raw := range body["preferences"].([]any) {
		row := raw.(map[string]any)
		if row["kind"] == kind {
			return row
		}
	}
	t.Fatalf("no preference row for %s in %v", kind, body)
	return nil
}

func TestNotificationPreferencesAreEveryRolesOwn(t *testing.T) {
	f := newFixture(t)

	// An auditor -- the most restricted role -- reads and changes their own.
	rec := f.do(t, http.MethodGet, "/api/v1/me/notification-preferences", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if n := len(body["preferences"].([]any)); n != len(notify.Catalog) {
		t.Fatalf("catalogue has %d rows, want %d", n, len(notify.Catalog))
	}
	assigned := prefRow(t, body, "incident.assigned")
	if assigned["locked"] != true || assigned["email"] != true || assigned["timing"] != "instant" {
		t.Fatalf("assigned row = %v", assigned)
	}
	high := prefRow(t, body, "incident.high")
	if high["email"] != false || high["timing"] != "hourly" {
		t.Fatalf("high default = %v, want email off, hourly", high)
	}
	channels := body["channels"].(map[string]any)
	if channels["email"].(map[string]any)["available"] != true || channels["push"].(map[string]any)["available"] != false ||
		channels["slack_dm"].(map[string]any)["available"] != false {
		t.Fatalf("channels = %v", channels)
	}
	if body["email"] != "auditor@alpha.example" {
		t.Fatalf("email = %v", body["email"])
	}

	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/notification-preferences", "token-a-auditor", map[string]any{
		"preferences": []map[string]any{{"kind": "incident.high", "email": true, "timing": "instant"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d: %s", rec.Code, rec.Body)
	}
	high = prefRow(t, decode(t, rec.Body), "incident.high")
	if high["email"] != true || high["timing"] != "instant" {
		t.Fatalf("after PUT high = %v", high)
	}
	if n := f.countAudit(t, "notification_preferences.update"); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}

	// The locked row cannot lose its last channel.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/notification-preferences", "token-a-auditor", map[string]any{
		"preferences": []map[string]any{{"kind": "incident.assigned", "email": false, "timing": "instant"}},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at least one channel") {
		t.Fatalf("turning off the assigned row = %d: %s", rec.Code, rec.Body)
	}
	// Channels that do not exist cannot be switched on.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/notification-preferences", "token-a-auditor", map[string]any{
		"preferences": []map[string]any{{"kind": "incident.high", "email": true, "push": true, "timing": "instant"}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("push on = %d: %s", rec.Code, rec.Body)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/notification-preferences", "token-a-auditor", map[string]any{
		"preferences": []map[string]any{{"kind": "incident.high", "email": true, "timing": "weekly"}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad timing = %d", rec.Code)
	}

	// Mine, not yours: the admin's row is untouched.
	rec = f.do(t, http.MethodGet, "/api/v1/me/notification-preferences", "token-a")
	if high := prefRow(t, decode(t, rec.Body), "incident.high"); high["email"] != false {
		t.Fatalf("the auditor's change leaked onto the admin: %v", high)
	}

	if rec := f.do(t, http.MethodGet, "/api/v1/me/notification-preferences", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials = %d", rec.Code)
	}
}

func TestQuietHoursRoundTrip(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/me/quiet-hours", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d", rec.Code)
	}
	q := decode(t, rec.Body)
	if q["enabled"] != false || q["from_minute"] != float64(1320) || q["to_minute"] != float64(450) || q["critical_override"] != true {
		t.Fatalf("default quiet hours = %v", q)
	}
	if q["timezone"] == "" {
		t.Fatal("default timezone is empty")
	}

	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/quiet-hours", "token-a-analyst", map[string]any{
		"enabled": true, "from_minute": 1320, "to_minute": 450, "timezone": "Asia/Kolkata", "critical_override": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d: %s", rec.Code, rec.Body)
	}
	q = decode(t, f.do(t, http.MethodGet, "/api/v1/me/quiet-hours", "token-a-analyst").Body)
	if q["enabled"] != true || q["timezone"] != "Asia/Kolkata" || q["critical_override"] != false {
		t.Fatalf("after PUT = %v", q)
	}
	if n := f.countAudit(t, "quiet_hours.update"); n != 1 {
		t.Fatalf("audit rows = %d", n)
	}

	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/quiet-hours", "token-a-analyst", map[string]any{
		"enabled": true, "from_minute": 1320, "to_minute": 450, "timezone": "Mars/Olympus",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad timezone = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/me/quiet-hours", "token-a-analyst", map[string]any{
		"enabled": true, "from_minute": 1500, "to_minute": 450, "timezone": "UTC",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad minute = %d", rec.Code)
	}
	// Someone else's default is still off.
	if q := decode(t, f.do(t, http.MethodGet, "/api/v1/me/quiet-hours", "token-a").Body); q["enabled"] != false {
		t.Fatalf("the analyst's quiet hours leaked onto the admin: %v", q)
	}
}

func TestTestNotificationEmailGoesToTheCaller(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodPost, "/api/v1/me/notifications/test", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST = %d: %s", rec.Code, rec.Body)
	}
	m, ok := f.mailer.last()
	if !ok || m.To != "admin@alpha.example" || !strings.Contains(m.Subject, "Test") {
		t.Fatalf("mail = %+v ok=%v", m, ok)
	}
	if n := f.countAudit(t, "notifications.test_email"); n != 1 {
		t.Fatalf("audit rows = %d", n)
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/me/notifications/test", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials = %d", rec.Code)
	}

	// No relay: say so, do not panic.
	bare := newFixtureWithOptions(t, func(o *api.Options) { o.Mailer = nil })
	if rec := bare.do(t, http.MethodPost, "/api/v1/me/notifications/test", "token-a"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no mailer = %d: %s", rec.Code, rec.Body)
	}
}

func TestAssigningAnIncidentNotifiesTheAssignee(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	analyst, err := f.env.DB.UserByEmail(ctx, f.tenantA.ID, "analyst@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	before := f.mailer.count()

	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/assign", "token-a", map[string]any{"assigned_to": analyst.ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("assign = %d: %s", rec.Code, rec.Body)
	}

	feed := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1&limit=10", "token-a-analyst").Body)
	if feed["unread"] != float64(1) {
		t.Fatalf("assignee feed = %v", feed)
	}
	row := feed["notifications"].([]any)[0].(map[string]any)
	if row["title"] != "Incident assigned to you" || row["link"] != "/incidents?id="+incidentID.String() || row["read_at"] != nil {
		t.Fatalf("row = %v", row)
	}
	bodyText := row["body"].(string)
	// Who, channel, device, risk band: yes. The file: never.
	if !strings.Contains(bodyText, "priya@alpha.example") || !strings.Contains(bodyText, "USB channel") || !strings.Contains(bodyText, "alpha-laptop") || !strings.Contains(bodyText, "High") {
		t.Errorf("body lacks who/channel/device/risk: %q", bodyText)
	}
	if strings.Contains(bodyText, "customers.csv") || strings.Contains(bodyText, "RESTRICTED") {
		t.Errorf("body names the file or label: %q", bodyText)
	}
	if f.mailer.count() != before+1 {
		t.Fatalf("emails sent = %d, want 1 more", f.mailer.count()-before)
	}
	if m, _ := f.mailer.last(); m.To != analyst.Email || strings.Contains(m.Body, "customers.csv") {
		t.Fatalf("email = %+v", m)
	}

	// Nobody else: not the assigner, not another tenant.
	if feed := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-a").Body); feed["unread"] != float64(0) {
		t.Fatalf("assigner got a notification: %v", feed)
	}
	if feed := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-b").Body); feed["unread"] != float64(0) {
		t.Fatalf("another tenant saw it: %v", feed)
	}

	// Read it.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/me/notifications/read", "token-a-analyst", map[string]any{"ids": []string{row["id"].(string)}})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["marked"] != float64(1) {
		t.Fatalf("read = %d: %s", rec.Code, rec.Body)
	}
	if feed := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-a-analyst").Body); feed["unread"] != float64(0) {
		t.Fatalf("still unread: %v", feed)
	}
	all := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications", "token-a-analyst").Body)
	if len(all["notifications"].([]any)) != 1 {
		t.Fatalf("read rows should still list: %v", all)
	}
	// Mark it unread again (N4); another person's mark-unread of it does nothing.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/me/notifications/unread", "token-a", map[string]any{"ids": []string{row["id"].(string)}}); rec.Code != http.StatusOK || decode(t, rec.Body)["marked_unread"] != float64(0) {
		t.Fatalf("someone else's unread = %d: %s", rec.Code, rec.Body)
	}
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/me/notifications/unread", "token-a-analyst", map[string]any{"ids": []string{row["id"].(string)}})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["marked_unread"] != float64(1) {
		t.Fatalf("unread = %d: %s", rec.Code, rec.Body)
	}
	// Mark all read returns the ids it marked, so the console can undo it.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/me/notifications/read", "token-a-analyst", map[string]any{"all": true})
	if body := decode(t, rec.Body); rec.Code != http.StatusOK || body["marked"] != float64(1) ||
		len(body["ids"].([]any)) != 1 || body["ids"].([]any)[0] != row["id"] {
		t.Fatalf("mark all = %d: %v", rec.Code, body)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/me/notifications/unread", "token-a-analyst", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty unread body = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/me/notifications/read", "token-a-analyst", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty read body = %d", rec.Code)
	}
}

func TestTurningEnforcementOffReachesTheWholeTenant(t *testing.T) {
	f := newFixture(t)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/enforcement", strings.NewReader(`{"disabled": true, "reason": "kernel shim regression"}`))
	req.Header.Set("Authorization", "Bearer token-a")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable = %d: %s", rec.Code, rec.Body)
	}
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		feed := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", token).Body)
		if feed["unread"] != float64(1) {
			t.Fatalf("%s: feed = %v", token, feed)
		}
		row := feed["notifications"].([]any)[0].(map[string]any)
		if row["title"] != "Emergency stop engaged" || !strings.Contains(row["body"].(string), "kernel shim regression") {
			t.Fatalf("%s: row = %v", token, row)
		}
	}
	if feed := decode(t, f.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-b").Body); feed["unread"] != float64(0) {
		t.Fatalf("tenant B heard about tenant A's switch: %v", feed)
	}
}

func TestNotificationRoutesAreAdminOnly(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"kind": "email", "destination": "soc@alpha.example", "events": []string{"incident.critical"}}
	for _, token := range []string{"token-a-analyst", "token-a-auditor", "token-a-evidence"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/notification-routes", token); rec.Code != http.StatusForbidden {
			t.Errorf("%s GET = %d", token, rec.Code)
		}
		if rec := f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", token, body); rec.Code != http.StatusForbidden {
			t.Errorf("%s POST = %d", token, rec.Code)
		}
	}
	if n := f.countAudit(t, "notification_route.create"); n != 0 {
		t.Fatalf("a refused create was audited %d times", n)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/notification-routes", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials = %d", rec.Code)
	}
	// Admins see an empty list, not an error.
	rec := f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-a")
	if rec.Code != http.StatusOK || len(decode(t, rec.Body)["routes"].([]any)) != 0 {
		t.Fatalf("admin GET = %d: %s", rec.Code, rec.Body)
	}
}

func TestNotificationRouteLifecycle(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.SIEMReach = siem.ReachPrivate })

	got := make(chan map[string]any, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		got <- payload
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", map[string]any{
		"kind": "slack", "destination": srv.URL, "events": []string{"enforcement.disabled", "incident.critical"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	route := decode(t, rec.Body)
	id := route["id"].(string)
	if route["enabled"] != true || route["failing"] != false || route["signed"] != false || len(route["events"].([]any)) != 2 {
		t.Fatalf("route = %v", route)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/notification-routes/"+id, "token-a", map[string]any{
		"events": []string{"incident.high"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update events = %d: %s", rec.Code, rec.Body)
	}
	updated := decode(t, rec.Body)
	if updated["destination"] != route["destination"] || len(updated["events"].([]any)) != 1 || updated["events"].([]any)[0] != "incident.high" {
		t.Fatalf("updated route = %v", updated)
	}
	if rec = f.sendJSON(t, http.MethodPut, "/api/v1/notification-routes/"+id, "token-a", map[string]any{
		"events": []string{},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty events = %d", rec.Code)
	}

	list := decode(t, f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-a").Body)
	if len(list["routes"].([]any)) != 1 {
		t.Fatalf("list = %v", list)
	}

	// Test button.
	rec = f.do(t, http.MethodPost, "/api/v1/notification-routes/"+id+"/test", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("test = %d: %s", rec.Code, rec.Body)
	}
	select {
	case p := <-got:
		if !strings.Contains(p["text"].(string), "Test notification") {
			t.Fatalf("test payload = %v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the test delivery never arrived")
	}
	list = decode(t, f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-a").Body)
	if r := list["routes"].([]any)[0].(map[string]any); r["last_delivery_at"] == nil {
		t.Fatalf("no last_delivery_at after a successful test: %v", r)
	}

	// Another tenant's admin: the id does not resolve.
	if rec := f.do(t, http.MethodPost, "/api/v1/notification-routes/"+id+"/test", "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B test = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/notification-routes/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B delete = %d", rec.Code)
	}
	if l := decode(t, f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-b").Body); len(l["routes"].([]any)) != 0 {
		t.Fatalf("tenant B list = %v", l)
	}

	// Pause: a real event is not delivered. Resume: it is. The events were
	// narrowed to incident.high above; listen to the emergency stop again so
	// only the pause decides whether it arrives.
	if rec = f.sendJSON(t, http.MethodPut, "/api/v1/notification-routes/"+id, "token-a", map[string]any{
		"events": []string{"enforcement.disabled", "incident.high"},
	}); rec.Code != http.StatusOK {
		t.Fatalf("restore events = %d: %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodPost, "/api/v1/notification-routes/"+id+"/pause", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["enabled"] != false {
		t.Fatalf("pause = %d: %s", rec.Code, rec.Body)
	}
	disable := func() {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/enforcement", strings.NewReader(`{"disabled": true, "reason": "drill"}`))
		req.Header.Set("Authorization", "Bearer token-a")
		w := httptest.NewRecorder()
		f.server.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("disable enforcement = %d: %s", w.Code, w.Body)
		}
	}
	disable()
	select {
	case p := <-got:
		t.Fatalf("a paused route delivered: %v", p)
	case <-time.After(150 * time.Millisecond):
	}
	rec = f.do(t, http.MethodPost, "/api/v1/notification-routes/"+id+"/resume", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["enabled"] != true {
		t.Fatalf("resume = %d: %s", rec.Code, rec.Body)
	}
	disable()
	select {
	case p := <-got:
		if !strings.Contains(p["text"].(string), "Emergency stop engaged") {
			t.Fatalf("delivery = %v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a resumed route did not deliver")
	}

	// Remove, with the reason the console asks for.
	rec = f.sendJSON(t, http.MethodDelete, "/api/v1/notification-routes/"+id, "token-a", map[string]any{"reason": "channel archived"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d: %s", rec.Code, rec.Body)
	}
	if l := decode(t, f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-a").Body); len(l["routes"].([]any)) != 0 {
		t.Fatalf("list after delete = %v", l)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/notification-routes/"+id, "token-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete = %d", rec.Code)
	}

	for action, want := range map[string]int{
		"notification_route.create": 1, "notification_route.test": 1, "notification_route.pause": 1,
		"notification_route.resume": 1, "notification_route.delete": 1,
	} {
		if n := f.countAudit(t, action); n != want {
			t.Errorf("audit %s = %d, want %d", action, n, want)
		}
	}
	if d := f.lastAuditDetail(t, "notification_route.delete"); d["reason"] != "channel archived" {
		t.Fatalf("delete audit detail = %v", d)
	}
}

func TestNotificationRouteRefusesAHostnameThatResolvesPrivately(t *testing.T) {
	// The fixture's webhooks service is ReachPrivate so tests can receive on
	// loopback; the public policy is what a hosted deployment runs under.
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.Webhooks = webhooks.New(nil, nil, siem.ReachPublic, "https://console.example", nil)
	})
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", map[string]any{
		"kind": "slack", "destination": "https://localhost/services/T0/B0/x", "events": []string{"incident.critical"},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "localhost") {
		t.Fatalf("a slack route at a loopback hostname = %d: %s (want 400 naming the host)", rec.Code, rec.Body)
	}
	// A loopback address is refused in the form's own words: no "siem:"
	// prefix from the shared guard, and the field is "the destination".
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", map[string]any{
		"kind": "slack", "destination": "https://127.0.0.1/services/T0/B0/x", "events": []string{"incident.critical"},
	})
	if body := rec.Body.String(); rec.Code != http.StatusBadRequest || strings.Contains(body, "siem") ||
		!strings.Contains(body, "the destination") || !strings.Contains(body, "127.0.0.1") {
		t.Fatalf("a slack route at a loopback address = %d: %s", rec.Code, body)
	}
	if l := decode(t, f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-a").Body); len(l["routes"].([]any)) != 0 {
		t.Fatalf("the refused route was stored: %v", l)
	}
}

func TestNotificationRouteValidation(t *testing.T) {
	f := newFixture(t) // ReachPublic: a loopback or http URL is refused
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"unknown kind", map[string]any{"kind": "fax", "destination": "x", "events": []string{"incident.critical"}}, "kind must be"},
		{"no events", map[string]any{"kind": "email", "destination": "a@alpha.example", "events": []string{}}, "at least one event"},
		{"unknown event", map[string]any{"kind": "email", "destination": "a@alpha.example", "events": []string{"incident.sneezed"}}, "unknown event"},
		{"bad address", map[string]any{"kind": "email", "destination": "not an address", "events": []string{"incident.critical"}}, "invalid email"},
		{"pagerduty without key", map[string]any{"kind": "pagerduty", "destination": "DLP on-call", "events": []string{"incident.critical"}}, "routing key"},
		{"http webhook", map[string]any{"kind": "slack", "destination": "http://hooks.example/x", "events": []string{"incident.critical"}}, "https"},
		{"not a url", map[string]any{"kind": "teams", "destination": "nope", "events": []string{"incident.critical"}}, "not a URL"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", c.body)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
				t.Fatalf("= %d: %s (want 400 mentioning %q)", rec.Code, rec.Body, c.want)
			}
		})
	}
	// A well-formed email route is accepted and its list normalised.
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", map[string]any{
		"kind": "email", "destination": " dpo@alpha.example ,soc@alpha.example", "events": []string{"weekly.summary", "weekly.summary"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("email route = %d: %s", rec.Code, rec.Body)
	}
	r := decode(t, rec.Body)
	if r["destination"] != "dpo@alpha.example, soc@alpha.example" || len(r["events"].([]any)) != 1 {
		t.Fatalf("normalised route = %v", r)
	}
	// A PagerDuty route stores its key sealed and reports itself signed.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", map[string]any{
		"kind": "pagerduty", "destination": "DLP on-call", "routing_key": "R0123456789ABCDEF0123456789ABCDEF", "events": []string{"incident.critical"},
	})
	if rec.Code != http.StatusCreated || decode(t, rec.Body)["signed"] != true {
		t.Fatalf("pagerduty route = %d: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "R0123456789ABCDEF") {
		t.Fatal("the routing key came back in the response")
	}
}

func TestAFailingRouteIsMarkedAndTheTestButtonSaysSo(t *testing.T) {
	f := newFixtureWithOptions(t, func(o *api.Options) { o.SIEMReach = siem.ReachPrivate })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/notification-routes", "token-a", map[string]any{
		"kind": "teams", "destination": srv.URL, "events": []string{"rollout.halted"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	rec = f.do(t, http.MethodPost, "/api/v1/notification-routes/"+id+"/test", "token-a")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "502") {
		t.Fatalf("test against a broken receiver = %d: %s", rec.Code, rec.Body)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/notification-routes", "token-a").Body)
	r := list["routes"].([]any)[0].(map[string]any)
	if r["failing"] != true || r["last_error"] == nil {
		t.Fatalf("route health = %v", r)
	}
	if d := f.lastAuditDetail(t, "notification_route.test"); d["ok"] != false {
		t.Fatalf("test audit detail = %v", d)
	}
}
