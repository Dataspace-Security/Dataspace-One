package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The fixture builds the server with the zero-value SIEMReach, which is
// ReachPublic -- the multi-tenant service. That is the interesting case: the
// destination URL is a tenant administrator's input to our own network.

func (f *fixture) putSIEM(t *testing.T, token string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/siem", bytes.NewReader(raw))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func webhook(url string) map[string]any {
	return map[string]any{"name": "soc", "kind": "webhook", "url": url, "secret": "s3cr3t"}
}

// --- SSRF ------------------------------------------------------------------

// A destination URL is the only tenant-supplied value the control plane
// connects *to*. On the hosted service, an address inside our own network is
// not a SIEM -- it is a request the tenant is asking us to make on their behalf.
func TestInternalDestinationsAreRefusedOnTheHostedService(t *testing.T) {
	f := newFixture(t)

	for _, target := range []string{
		"https://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"https://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://10.0.0.5/collector",
		"https://127.0.0.1:9200/_bulk",
		"https://192.168.1.10/hook",
		"https://100.64.0.1/hook",
		// RFC 6761 loopback names: accepted at save before, then refused at
		// every send.
		"https://localhost:9200/_bulk",
		"https://LocalHost./hook",
		"https://collector.localhost/hook",
	} {
		rec := f.putSIEM(t, "token-a", webhook(target))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400; the control plane would connect to it",
				target, rec.Code)
		}
	}

	// And the syslog form of the same thing.
	rec := f.putSIEM(t, "token-a", map[string]any{
		"name": "soc", "kind": "syslog_tcp", "url": "169.254.169.254:514",
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("syslog to the metadata service = %d, want 400", rec.Code)
	}
	rec = f.putSIEM(t, "token-a", map[string]any{
		"name": "soc", "kind": "syslog_tcp", "url": "localhost:9",
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("syslog to localhost = %d, want 400", rec.Code)
	}
}

func TestPlaintextWebhooksAreRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.putSIEM(t, "token-a", webhook("http://siem.bank.example/hook"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("http webhook = %d, want 400; events carry file paths and user names", rec.Code)
	}
}

func TestAPublicDestinationIsAccepted(t *testing.T) {
	f := newFixture(t)
	rec := f.putSIEM(t, "token-a", webhook("https://siem.bank.example/hook"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d, body %s", rec.Code, rec.Body)
	}
}

// --- The secret ------------------------------------------------------------

// A webhook signing key proves a delivery came from us. A console that could
// read it back would let anyone with console access forge deliveries into the
// tenant's SIEM -- so it is write-only, even for the admin who set it.
func TestTheWebhookSecretIsNeverReadableBack(t *testing.T) {
	f := newFixture(t)

	const secret = "an-unmistakable-signing-key"
	rec := f.putSIEM(t, "token-a", map[string]any{
		"name": "soc", "kind": "webhook",
		"url": "https://siem.bank.example/hook", "secret": secret,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d, body %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("the create response echoed the secret: %s", rec.Body)
	}

	list := f.do(t, http.MethodGet, "/api/v1/siem", "token-a")
	if list.Code != http.StatusOK {
		t.Fatalf("GET = %d", list.Code)
	}
	if strings.Contains(list.Body.String(), secret) {
		t.Fatalf("the list response disclosed the secret: %s", list.Body)
	}
	// Not even the sealed form. It is still key material, it belongs to the
	// deployment's KEK rather than to the console, and there is no reason for a
	// browser to hold a copy of it.
	var sealed []byte
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select secret_sealed from siem_destinations where tenant_id = $1 and name = 'soc'`,
		f.tenantA.ID).Scan(&sealed); err != nil {
		t.Fatalf("read sealed secret: %v", err)
	}
	if len(sealed) == 0 {
		t.Fatal("the secret was not stored at all")
	}
	if encoded, err := json.Marshal(sealed); err == nil {
		fragment := strings.Trim(string(encoded), `"`)
		if strings.Contains(list.Body.String(), fragment) {
			t.Fatalf("the list response returned the sealed secret: %s", list.Body)
		}
	}

	// Nor in the audit trail, which auditors read routinely.
	if trail := auditRows(t, f, "siem.configure"); strings.Contains(trail, secret) {
		t.Fatalf("the audit trail recorded the secret: %s", trail)
	}
}

// auditRows returns the stored audit entries for an action, metadata included.
// Read from the table rather than through an endpoint: the question is what was
// persisted, not what some handler chose to render.
func auditRows(t *testing.T, f *fixture, action string) string {
	t.Helper()
	rows, err := f.env.AdminConn(t).Query(t.Context(), `
		select coalesce(target_id, ''), detail
		from audit_log where tenant_id = $1 and action = $2`,
		f.tenantA.ID, action)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	defer rows.Close()

	var b strings.Builder
	for rows.Next() {
		var target, meta string
		if err := rows.Scan(&target, &meta); err != nil {
			t.Fatalf("scan audit row: %v", err)
		}
		b.WriteString(target + " " + meta + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("audit rows: %v", err)
	}
	return b.String()
}

// The secret survives an edit that does not supply one. Otherwise an admin
// changing MinRisk in the console would silently unsign the feed, and the
// receiver would start rejecting deliveries for no visible reason.
func TestEditingADestinationKeepsItsSecret(t *testing.T) {
	f := newFixture(t)

	if rec := f.putSIEM(t, "token-a", webhook("https://siem.bank.example/hook")); rec.Code != http.StatusOK {
		t.Fatalf("create = %d, body %s", rec.Code, rec.Body)
	}
	if rec := f.putSIEM(t, "token-a", map[string]any{
		"name": "soc", "kind": "webhook",
		"url": "https://siem.bank.example/hook", "min_risk": 80,
	}); rec.Code != http.StatusOK {
		t.Fatalf("edit = %d, body %s", rec.Code, rec.Body)
	}

	var sealed []byte
	if err := f.env.AdminConn(t).QueryRow(t.Context(),
		`select secret_sealed from siem_destinations where tenant_id = $1 and name = 'soc'`,
		f.tenantA.ID).Scan(&sealed); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(sealed) == 0 {
		t.Fatal("an unrelated edit dropped the signing key; the feed would silently become unsigned")
	}
}

// --- Access control --------------------------------------------------------

// Redirecting a tenant's event stream is an admin action. An analyst who could
// do it could exfiltrate the whole feed to an address of their choosing.
func TestOnlyAdminsCanChangeDestinations(t *testing.T) {
	f := newFixture(t)

	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if rec := f.putSIEM(t, token, webhook("https://attacker.example/collect")); rec.Code != http.StatusForbidden {
			t.Errorf("PUT as %s = %d, want 403", token, rec.Code)
		}
		if rec := f.do(t, http.MethodDelete, "/api/v1/siem/soc", token); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE as %s = %d, want 403", token, rec.Code)
		}
		if rec := f.do(t, http.MethodPost, "/api/v1/siem/soc/test", token); rec.Code != http.StatusForbidden {
			t.Errorf("POST test as %s = %d, want 403", token, rec.Code)
		}
	}
}

func TestOneTenantCannotSeeOrRedirectAnothersFeed(t *testing.T) {
	f := newFixture(t)

	if rec := f.putSIEM(t, "token-a", webhook("https://alpha-soc.example/hook")); rec.Code != http.StatusOK {
		t.Fatalf("create as A = %d, body %s", rec.Code, rec.Body)
	}

	list := f.do(t, http.MethodGet, "/api/v1/siem", "token-b")
	if list.Code != http.StatusOK {
		t.Fatalf("GET as B = %d", list.Code)
	}
	if strings.Contains(list.Body.String(), "alpha-soc.example") {
		t.Fatalf("tenant B can see tenant A's SOC address: %s", list.Body)
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/siem/soc", "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("B deleting A's destination = %d, want 404", rec.Code)
	}
	if list := f.do(t, http.MethodGet, "/api/v1/siem", "token-a"); !strings.Contains(list.Body.String(), "alpha-soc.example") {
		t.Fatal("tenant B deleted tenant A's destination")
	}
}

// --- Validation ------------------------------------------------------------

func TestBadDestinationsAreRejected(t *testing.T) {
	f := newFixture(t)

	cases := []struct {
		why  string
		body map[string]any
	}{
		{"unknown kind", map[string]any{"name": "soc", "kind": "kafka", "url": "https://x.example"}},
		{"syslog without a port", map[string]any{"name": "soc", "kind": "syslog_tcp", "url": "collector.example"}},
		{"empty name", map[string]any{"name": "", "kind": "webhook", "url": "https://x.example"}},
		{"name with a slash", map[string]any{"name": "a/b", "kind": "webhook", "url": "https://x.example"}},
		{"min_risk out of range", map[string]any{
			"name": "soc", "kind": "webhook", "url": "https://x.example", "min_risk": 900}},
	}
	for _, c := range cases {
		if rec := f.putSIEM(t, "token-a", c.body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", c.why, rec.Code)
		}
	}
}

// Configuring where a tenant's event stream goes is exactly the change an
// auditor asks to see a trail for.
func TestConfiguringADestinationIsAudited(t *testing.T) {
	f := newFixture(t)

	if rec := f.putSIEM(t, "token-a", webhook("https://siem.bank.example/hook")); rec.Code != http.StatusOK {
		t.Fatalf("create = %d, body %s", rec.Code, rec.Body)
	}

	trail := auditRows(t, f, "siem.configure")
	if trail == "" {
		t.Fatal("configuring a SIEM destination left no audit entry")
	}
	if !strings.Contains(trail, "siem.bank.example") {
		t.Fatalf("the audit entry does not record where the feed was pointed: %s", trail)
	}
	if !strings.Contains(trail, "soc") {
		t.Fatalf("the audit entry does not name the destination: %s", trail)
	}
}

// A Splunk HEC destination is a URL and a token. The token is sealed like a
// webhook secret and, like one, kept when the destination is saved again
// without it -- but a destination can never exist without one.
func TestASplunkHECDestinationNeedsItsToken(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"name": "splunk", "kind": "splunk_hec", "url": "https://splunk.bank.example:8088"}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", body)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "token") {
		t.Fatalf("no token = %d %s, want 400 asking for the token", rec.Code, rec.Body)
	}
	body["secret"] = "hec-token-123"
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", body); rec.Code != http.StatusOK {
		t.Fatalf("with a token = %d %s", rec.Code, rec.Body)
	}
	delete(body, "secret")
	body["min_risk"] = 60
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a", body); rec.Code != http.StatusOK {
		t.Fatalf("re-saving without the token = %d %s, want 200 (the stored token is kept)", rec.Code, rec.Body)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/siem", "token-a",
		map[string]any{"name": "plain", "kind": "splunk_hec", "url": "http://splunk.bank.example:8088", "secret": "t"}); rec.Code != http.StatusBadRequest {
		t.Errorf("plaintext HEC on the hosted service = %d, want 400", rec.Code)
	}
}
