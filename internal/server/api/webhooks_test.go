package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

// --- Helpers ---------------------------------------------------------------

type hookRequest struct {
	header http.Header
	body   []byte
}

// hookReceiver is a loopback webhook consumer that records what it gets. The
// fixture's webhook service runs with ReachPrivate (see api_test.go) so the
// loopback address is allowed.
type hookReceiver struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	got    []hookRequest
}

func newHookReceiver(t *testing.T, status int) *hookReceiver {
	t.Helper()
	rx := &hookReceiver{status: status}
	rx.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rx.mu.Lock()
		rx.got = append(rx.got, hookRequest{header: r.Header.Clone(), body: body})
		status := rx.status
		rx.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(rx.Close)
	return rx
}

func (rx *hookReceiver) requests() []hookRequest {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	return append([]hookRequest(nil), rx.got...)
}

// createWebhook posts an endpoint as token and returns the response body.
func (f *fixture) createWebhook(t *testing.T, token, url string, events ...string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/webhooks", token, map[string]any{"url": url, "events": events})
	if rec.Code != http.StatusCreated {
		return rec, nil
	}
	return rec, decode(t, rec.Body)
}

func endpointID(t *testing.T, body map[string]any) string {
	t.Helper()
	ep, ok := body["endpoint"].(map[string]any)
	if !ok {
		t.Fatalf("no endpoint in %v", body)
	}
	return ep["id"].(string)
}

func (f *fixture) webhookDeliveries(t *testing.T, token string) []map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/webhooks/deliveries", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("list deliveries: %d %s", rec.Code, rec.Body)
	}
	list, _ := decode(t, rec.Body)["deliveries"].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, d := range list {
		out = append(out, d.(map[string]any))
	}
	return out
}

// noticeData unmarshals a delivered body and returns its data object.
func noticeData(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var notice struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &notice); err != nil {
		t.Fatalf("notice is not JSON: %v\n%s", err, body)
	}
	return notice.Data
}

func (f *fixture) countWebhookAudit(t *testing.T, action string) int {
	t.Helper()
	conn := f.env.AdminConn(t)
	var count int
	if err := conn.QueryRow(context.Background(), `
		select count(*) from audit_log
		where tenant_id = $1 and action = $2 and target_type = 'webhook_endpoint'`,
		f.tenantA.ID, action).Scan(&count); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	return count
}

// --- Create: secret shown once, URL guarded, audited ------------------------

func TestCreateWebhookReturnsTheSecretOnceAndNeverAgain(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)

	rec, body := f.createWebhook(t, "token-a", rx.URL, "incident.created", "incident.resolved")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	secret, _ := body["secret"].(string)
	if !strings.HasPrefix(secret, "whsec_") || len(secret) < 40 {
		t.Fatalf("secret = %q, want a whsec_ prefixed 256-bit secret", secret)
	}
	ep := body["endpoint"].(map[string]any)
	if ep["url"] != rx.URL || ep["enabled"] != true || ep["failing"] != false {
		t.Errorf("endpoint = %v", ep)
	}
	if ep["created_by"] != "admin@alpha.example" {
		t.Errorf("created_by = %v", ep["created_by"])
	}
	for _, k := range []string{"secret", "secret_sealed", "previous_secret_sealed"} {
		if _, present := ep[k]; present {
			t.Errorf("endpoint row carries %q", k)
		}
	}

	// The list never shows it again.
	rec = f.do(t, http.MethodGet, "/api/v1/webhooks", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatal("the signing secret came back from the list endpoint")
	}
	listed := decode(t, rec.Body)
	if n := len(listed["endpoints"].([]any)); n != 1 {
		t.Errorf("listed %d endpoints, want 1", n)
	}
	if events := listed["events"].([]any); len(events) != len(webhooks.Events) {
		t.Errorf("the list offers %d subscribable events, want %d", len(events), len(webhooks.Events))
	}

	if n := f.countWebhookAudit(t, "webhook.create"); n != 1 {
		t.Errorf("webhook.create audited %d times, want 1", n)
	}
	conn := f.env.AdminConn(t)
	var detail string
	if err := conn.QueryRow(context.Background(),
		`select detail::text from audit_log where tenant_id = $1 and action = 'webhook.create'`,
		f.tenantA.ID).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, secret) {
		t.Error("the audit entry carries the signing secret")
	}
	if !strings.Contains(detail, rx.URL) {
		t.Errorf("the audit entry does not name the url: %s", detail)
	}
}

func TestCreateWebhookRefusesBadInput(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name   string
		body   map[string]any
		wantIn string
	}{
		// The fixture's reach policy is the customer-hosted one, under which
		// RFC 1918 is allowed; the public-policy refusals are the webhooks
		// package's own tests. Link-local is refused under both.
		{"metadata service", map[string]any{"url": "https://169.254.169.254/x", "events": []string{"incident.created"}}, "private or internal"},
		{"not https", map[string]any{"url": "ftp://hooks.example.com/x", "events": []string{"incident.created"}}, "must be https"},
		{"unknown event", map[string]any{"url": "https://8.8.8.8/x", "events": []string{"incident.deleted"}}, "unknown event"},
		{"no events", map[string]any{"url": "https://8.8.8.8/x", "events": []string{}}, "at least one event"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.postJSON(t, "/api/v1/webhooks", "token-a", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body %s)", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), tc.wantIn) {
				t.Errorf("error %s does not mention %q", rec.Body, tc.wantIn)
			}
		})
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/webhooks", "token-a"); !strings.Contains(rec.Body.String(), `"endpoints":[]`) {
		t.Errorf("a refused endpoint was stored: %s", rec.Body)
	}
}

// --- Roles and isolation ---------------------------------------------------

func TestWebhookRoutesAreAdminOnly(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	_, body := f.createWebhook(t, "token-a", rx.URL, "incident.created")
	id := endpointID(t, body)

	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/webhooks"},
		{http.MethodPost, "/api/v1/webhooks"},
		{http.MethodGet, "/api/v1/webhooks/deliveries"},
		{http.MethodDelete, "/api/v1/webhooks/" + id},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/test"},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/rotate"},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/pause"},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/resume"},
	}
	for _, rt := range routes {
		for _, tok := range []string{"token-a-analyst", "token-a-auditor"} {
			if rec := f.do(t, rt.method, rt.path, tok); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s: %d, want 403", rt.method, rt.path, tok, rec.Code)
			}
		}
		if rec := f.do(t, rt.method, rt.path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s unauthenticated: %d, want 401", rt.method, rt.path, rec.Code)
		}
	}
	if rx.requests() != nil {
		t.Error("a refused caller triggered a delivery")
	}
}

func TestWebhooksAreInvisibleAcrossTenants(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	_, body := f.createWebhook(t, "token-a", rx.URL, "incident.created")
	id := endpointID(t, body)

	rec := f.do(t, http.MethodGet, "/api/v1/webhooks", "token-b")
	if !strings.Contains(rec.Body.String(), `"endpoints":[]`) {
		t.Errorf("tenant B sees tenant A's endpoints: %s", rec.Body)
	}
	for _, rt := range []struct{ method, path string }{
		{http.MethodDelete, "/api/v1/webhooks/" + id},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/test"},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/rotate"},
		{http.MethodPost, "/api/v1/webhooks/" + id + "/pause"},
	} {
		if rec := f.do(t, rt.method, rt.path, "token-b"); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s as tenant B: %d, want 404", rt.method, rt.path, rec.Code)
		}
	}
	// Still there, still enabled, never contacted.
	rec = f.do(t, http.MethodGet, "/api/v1/webhooks", "token-a")
	if !strings.Contains(rec.Body.String(), id) || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Errorf("tenant A's endpoint was touched: %s", rec.Body)
	}
	if rx.requests() != nil {
		t.Error("tenant B triggered a delivery to tenant A's receiver")
	}
}

// --- Send test: a real, signed, synchronous delivery -----------------------

func TestSendTestDeliversASignedNoticeAndRecordsIt(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	_, body := f.createWebhook(t, "token-a", rx.URL, "rollout.halted")
	id, secret := endpointID(t, body), body["secret"].(string)

	rec := f.do(t, http.MethodPost, "/api/v1/webhooks/"+id+"/test", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("test: %d %s", rec.Code, rec.Body)
	}
	out := decode(t, rec.Body)
	if out["ok"] != true || out["status"] != float64(200) {
		t.Fatalf("outcome = %v", out)
	}
	delivery := out["delivery"].(map[string]any)
	if delivery["state"] != "delivered" || delivery["event"] != "test" || delivery["attempt"] != float64(1) {
		t.Errorf("delivery = %v", delivery)
	}

	got := rx.requests()
	if len(got) != 1 {
		t.Fatalf("receiver saw %d requests", len(got))
	}
	req := got[0]
	if req.header.Get("X-Dataspace-Event") != "test" {
		t.Errorf("X-Dataspace-Event = %q", req.header.Get("X-Dataspace-Event"))
	}
	if req.header.Get("X-Dataspace-Delivery") != delivery["id"] {
		t.Errorf("X-Dataspace-Delivery = %q, row id %v", req.header.Get("X-Dataspace-Delivery"), delivery["id"])
	}
	ts := req.header.Get("X-Dataspace-Timestamp")
	if want := webhooks.Sign([]byte(secret), ts, req.body); req.header.Get("X-Dataspace-Signature") != want {
		t.Errorf("signature %q does not verify with the secret the create call returned", req.header.Get("X-Dataspace-Signature"))
	}

	// The deliveries table shows it, newest first, by host.
	rows := f.webhookDeliveries(t, "token-a")
	if len(rows) != 1 || rows[0]["state"] != "delivered" || rows[0]["host"] != strings.TrimPrefix(rx.URL, "http://") {
		t.Errorf("deliveries = %v", rows)
	}
	if _, present := rows[0]["payload"]; present {
		t.Error("the deliveries list carries the payload")
	}
	// And the endpoint reports the status.
	rec = f.do(t, http.MethodGet, "/api/v1/webhooks", "token-a")
	if !strings.Contains(rec.Body.String(), `"last_status":200`) {
		t.Errorf("endpoint does not report the last status: %s", rec.Body)
	}
	// Pressing Test made the control plane connect outward on an
	// operator's say-so: audited, with the receiver by host and the outcome.
	if f.countAudit(t, "webhook.test") != 1 {
		t.Fatal("no webhook.test audit row")
	}
	if d := f.lastAuditDetail(t, "webhook.test"); d["host"] != strings.TrimPrefix(rx.URL, "http://") ||
		d["ok"] != true || d["status"] != float64(200) || d["delivery"] != delivery["id"] {
		t.Errorf("webhook.test audit detail = %v", d)
	}
}

func TestSendTestReportsAFailingReceiverAndRetryNowSucceedsLater(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusServiceUnavailable)
	_, body := f.createWebhook(t, "token-a", rx.URL, "device.offline")
	id := endpointID(t, body)

	rec := f.do(t, http.MethodPost, "/api/v1/webhooks/"+id+"/test", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("test: %d %s", rec.Code, rec.Body)
	}
	out := decode(t, rec.Body)
	if out["ok"] != false || out["status"] != float64(503) || !strings.Contains(out["error"].(string), "503") {
		t.Fatalf("outcome = %v", out)
	}
	delivery := out["delivery"].(map[string]any)
	if delivery["state"] != "retrying" || delivery["attempt"] != float64(1) || delivery["max_attempts"] != float64(webhooks.MaxAttempts) {
		t.Errorf("delivery = %v", delivery)
	}

	// The receiver recovers; the operator presses Retry now.
	rx.mu.Lock()
	rx.status = http.StatusOK
	rx.mu.Unlock()
	rec = f.do(t, http.MethodPost, "/api/v1/webhooks/deliveries/"+delivery["id"].(string)+"/retry", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	out = decode(t, rec.Body)
	if out["ok"] != true || out["delivery"].(map[string]any)["state"] != "delivered" {
		t.Fatalf("retry outcome = %v", out)
	}
	// Retrying a delivered notice is refused rather than duplicated.
	rec = f.do(t, http.MethodPost, "/api/v1/webhooks/deliveries/"+delivery["id"].(string)+"/retry", "token-a")
	if rec.Code != http.StatusConflict {
		t.Errorf("retry of a delivered notice: %d, want 409", rec.Code)
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/webhooks/deliveries/"+delivery["id"].(string)+"/retry", "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("retry as tenant B: %d, want 404", rec.Code)
	}
	if got := len(rx.requests()); got != 2 {
		t.Errorf("receiver saw %d requests, want 2", got)
	}

	// The failed test and the successful retry are both on the record,
	// each with its own outcome; the refused retries are not.
	if d := f.lastAuditDetail(t, "webhook.test"); d["ok"] != false || d["status"] != float64(503) {
		t.Errorf("webhook.test audit detail = %v, want the 503 outcome", d)
	}
	if f.countAudit(t, "webhook.retry") != 1 {
		t.Fatalf("webhook.retry audit rows = %d, want 1 (a refused retry is not an attempt)", f.countAudit(t, "webhook.retry"))
	}
	if d := f.lastAuditDetail(t, "webhook.retry"); d["ok"] != true || d["host"] != strings.TrimPrefix(rx.URL, "http://") || d["delivery"] != delivery["id"] {
		t.Errorf("webhook.retry audit detail = %v", d)
	}
}

// --- Rotate, pause, resume, remove -----------------------------------------

func TestRotatePauseResumeRemoveAreAuditedAndTakeEffect(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	_, body := f.createWebhook(t, "token-a", rx.URL, "approval.requested")
	id, first := endpointID(t, body), body["secret"].(string)

	rec := f.do(t, http.MethodPost, "/api/v1/webhooks/"+id+"/rotate", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	rotated := decode(t, rec.Body)
	second, _ := rotated["secret"].(string)
	if second == "" || second == first {
		t.Fatalf("rotate returned secret %q (first was %q)", second, first)
	}
	if rotated["previous_valid_until"] == nil || rotated["endpoint"].(map[string]any)["previous_valid_until"] == nil {
		t.Errorf("rotate does not say how long the old secret lasts: %v", rotated)
	}
	// Deliveries now verify with the new secret and, for the grace window,
	// with the old one too.
	f.do(t, http.MethodPost, "/api/v1/webhooks/"+id+"/test", "token-a")
	req := rx.requests()[0]
	ts := req.header.Get("X-Dataspace-Timestamp")
	if req.header.Get("X-Dataspace-Signature") != webhooks.Sign([]byte(second), ts, req.body) {
		t.Error("delivery after rotation is not signed with the new secret")
	}
	if req.header.Get("X-Dataspace-Signature-Previous") != webhooks.Sign([]byte(first), ts, req.body) {
		t.Error("delivery after rotation is not also signed with the old secret")
	}

	rec = f.do(t, http.MethodPost, "/api/v1/webhooks/"+id+"/pause", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["endpoint"].(map[string]any)["enabled"] != false {
		t.Fatalf("pause: %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodPost, "/api/v1/webhooks/"+id+"/resume", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["endpoint"].(map[string]any)["enabled"] != true {
		t.Fatalf("resume: %d %s", rec.Code, rec.Body)
	}

	rec = f.do(t, http.MethodDelete, "/api/v1/webhooks/"+id, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/webhooks/"+id, "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("second delete: %d, want 404", rec.Code)
	}
	// The delivery rows went with it.
	if rows := f.webhookDeliveries(t, "token-a"); len(rows) != 0 {
		t.Errorf("deliveries survive their endpoint: %v", rows)
	}

	for _, action := range []string{"webhook.create", "webhook.rotate", "webhook.pause", "webhook.resume", "webhook.remove"} {
		if n := f.countWebhookAudit(t, action); n != 1 {
			t.Errorf("%s audited %d times, want 1", action, n)
		}
	}
	conn := f.env.AdminConn(t)
	var detail string
	if err := conn.QueryRow(context.Background(),
		`select detail::text from audit_log where tenant_id = $1 and action = 'webhook.rotate'`,
		f.tenantA.ID).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, first) || strings.Contains(detail, second) {
		t.Error("the rotate audit entry carries a secret")
	}
}

// --- Emission points: the product's own actions file notices ---------------

func TestResolvingAnIncidentEnqueuesANoticeWithoutTheFile(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	f.createWebhook(t, "token-a", rx.URL, "incident.resolved")
	// A second endpoint not subscribed to this event gets nothing.
	other := newHookReceiver(t, http.StatusOK)
	f.createWebhook(t, "token-a", other.URL, "incident.created")

	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	rec := f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/resolve", "token-a-analyst",
		map[string]any{"resolution": "true_positive"})
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", rec.Code, rec.Body)
	}

	rows := f.webhookDeliveries(t, "token-a")
	if len(rows) != 1 || rows[0]["event"] != "incident.resolved" || rows[0]["state"] != "queued" {
		t.Fatalf("deliveries after resolve = %v", rows)
	}
	// Nothing runs the worker in this test; Retry now delivers it.
	rec = f.do(t, http.MethodPost, "/api/v1/webhooks/deliveries/"+rows[0]["id"].(string)+"/retry", "token-a")
	if rec.Code != http.StatusOK || decode(t, rec.Body)["ok"] != true {
		t.Fatalf("deliver: %d %s", rec.Code, rec.Body)
	}

	got := rx.requests()
	if len(got) != 1 || len(other.requests()) != 0 {
		t.Fatalf("subscribed receiver saw %d, unsubscribed saw %d", len(got), len(other.requests()))
	}
	var notice struct {
		Event string         `json:"event"`
		Data  map[string]any `json:"data"`
	}
	if err := json.Unmarshal(got[0].body, &notice); err != nil {
		t.Fatal(err)
	}
	if notice.Event != "incident.resolved" || notice.Data["incident_id"] != incidentID.String() ||
		notice.Data["resolution"] != "true_positive" || notice.Data["resolved_by"] != "analyst@alpha.example" ||
		notice.Data["severity"] != "high" || notice.Data["channel"] != "usb" ||
		notice.Data["link"] != "https://console.example/incidents" {
		t.Errorf("notice = %s", got[0].body)
	}
	// seedIncident's event names C:\customers.csv; the notice must not.
	if strings.Contains(string(got[0].body), "customers.csv") {
		t.Errorf("the notice names the file: %s", got[0].body)
	}
	for _, k := range []string{"object_path", "matches", "evidence"} {
		if _, present := notice.Data[k]; present {
			t.Errorf("notice carries %q", k)
		}
	}
}

func TestDecidingAnApprovalEnqueuesANotice(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	f.createWebhook(t, "token-a", rx.URL, "approval.decided")
	approval := f.createApproval(t, "hook-decide")

	rec := f.postJSON(t, "/api/v1/approvals/"+approval.ID.String()+"/decide", "token-a",
		map[string]any{"approve": true, "note": "fine"})
	if rec.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	rows := f.webhookDeliveries(t, "token-a")
	if len(rows) != 1 || rows[0]["event"] != "approval.decided" {
		t.Fatalf("deliveries = %v", rows)
	}
	f.do(t, http.MethodPost, "/api/v1/webhooks/deliveries/"+rows[0]["id"].(string)+"/retry", "token-a")
	got := rx.requests()
	if len(got) != 1 {
		t.Fatalf("receiver saw %d", len(got))
	}
	data := noticeData(t, got[0].body)
	if data["approval_id"] != approval.ID.String() || data["status"] != "approved" ||
		data["decided_by"] != "admin@alpha.example" || data["channel"] != "ai_prompt" {
		t.Errorf("notice = %s", got[0].body)
	}
	// The prompt's message is for the approver's screen, not the notice.
	if strings.Contains(string(got[0].body), "Q3 forecast") {
		t.Errorf("the notice carries the approval message: %s", got[0].body)
	}
}

func TestDisablingEnforcementEnqueuesANoticeAndReenablingDoesNot(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	f.createWebhook(t, "token-a", rx.URL, "enforcement.disabled")

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a",
		map[string]any{"disabled": true, "reason": "false positives on the trading floor"})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/enforcement", "token-a", map[string]any{"disabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body)
	}

	rows := f.webhookDeliveries(t, "token-a")
	if len(rows) != 1 || rows[0]["event"] != "enforcement.disabled" {
		t.Fatalf("deliveries = %v", rows)
	}
	f.do(t, http.MethodPost, "/api/v1/webhooks/deliveries/"+rows[0]["id"].(string)+"/retry", "token-a")
	got := rx.requests()
	if len(got) != 1 {
		t.Fatalf("receiver saw %d", len(got))
	}
	data := noticeData(t, got[0].body)
	if data["reason"] != "false positives on the trading floor" || data["disabled_by"] != "admin@alpha.example" {
		t.Errorf("notice = %s", got[0].body)
	}
}

func TestAPausedEndpointRecordsSkippedDeliveries(t *testing.T) {
	f := newFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	_, body := f.createWebhook(t, "token-a", rx.URL, "incident.resolved")
	f.do(t, http.MethodPost, "/api/v1/webhooks/"+endpointID(t, body)+"/pause", "token-a")

	incidentID, _ := seedIncident(t, f, f.tenantA, nil)
	f.postJSON(t, "/api/v1/incidents/"+incidentID.String()+"/resolve", "token-a", map[string]any{"resolution": "false_positive"})

	rows := f.webhookDeliveries(t, "token-a")
	if len(rows) != 1 || rows[0]["state"] != "skipped" {
		t.Fatalf("deliveries = %v", rows)
	}
	if rx.requests() != nil {
		t.Error("a paused endpoint was sent to")
	}
}
