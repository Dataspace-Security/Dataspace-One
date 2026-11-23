package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func mailFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) { o.ConsoleURL = "https://one.example/console" })
}

func issueAddinToken(t *testing.T, f *fixture, token string) (secret, manifest string, code int) {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/mail/addin/token", token, map[string]any{})
	if rec.Code != http.StatusCreated {
		return "", "", rec.Code
	}
	var out struct {
		Secret   string `json:"secret"`
		Manifest string `json:"manifest"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Secret, out.Manifest, rec.Code
}

func mailCheck(t *testing.T, f *fixture, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mail/check", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func TestTheAddinTokenIsIssuedByAnAdminOnceAndFillsTheManifest(t *testing.T) {
	f := mailFixture(t)
	if _, _, code := issueAddinToken(t, f, "token-a-analyst"); code != http.StatusForbidden {
		t.Fatalf("an analyst issued a token: %d", code)
	}
	secret, manifest, code := issueAddinToken(t, f, "token-a")
	if code != http.StatusCreated || !strings.HasPrefix(secret, api.MailAddinTokenPrefix) {
		t.Fatalf("issue: %d %q", code, secret)
	}
	for _, want := range []string{
		"https://one.example/api/v1/mail/addin/assets/launchevent.js?k=" + secret,
		`<LaunchEvent Type="OnMessageSend"`,
	} {
		if !strings.Contains(manifest, want) {
			t.Errorf("manifest lacks %q", want)
		}
	}
	if strings.Contains(manifest, "{{") {
		t.Error("manifest still has a placeholder")
	}

	// The console shows the token's hint, never the token.
	rec := f.do(t, http.MethodGet, "/api/v1/mail/addin", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d", rec.Code)
	}
	if body := rec.Body.String(); strings.Contains(body, secret) || !strings.Contains(body, `"origin":"https://one.example"`) {
		t.Errorf("view = %s", body)
	}
}

func TestTheAddinTokenOnlyReachesTheCheck(t *testing.T) {
	f := mailFixture(t)
	secret, _, _ := issueAddinToken(t, f, "token-a")
	for _, path := range []string{"/api/v1/events", "/api/v1/devices", "/api/v1/mail/addin"} {
		if rec := f.do(t, http.MethodGet, path, secret); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with the add-in token: %d", path, rec.Code)
		}
	}
	// And a console credential does not reach the check.
	if rec := mailCheck(t, f, "token-a", map[string]any{"mailbox": "a@alpha.example"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("console token on the check: %d", rec.Code)
	}
}

func TestACheckRecordsTheEventAgainstTheAddinDeviceAndRotationRevokes(t *testing.T) {
	f := mailFixture(t)
	ctx := context.Background()
	secret, _, _ := issueAddinToken(t, f, "token-a")

	rec := mailCheck(t, f, secret, map[string]any{
		"mailbox":    "asha@alpha.example",
		"subject":    "KYC",
		"body":       "Customer PAN ABCPE1234F, please process.",
		"recipients": []string{"partner.example", "ravi@gmail.com"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("check: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("the check does not allow the JavaScript-only runtime's origin")
	}
	var out map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&out)
	// No policy is published: the endpoint's stance is log and allow.
	if out["allow"] != true || out["recorded"] != true {
		t.Fatalf("answer = %v", out)
	}

	events, err := f.env.DB.ListEvents(ctx, f.tenantA.ID, store.EventFilter{Channel: "email"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	ev := events[0]
	if ev.ActorUser != "asha@alpha.example" || ev.DestinationDetail != "gmail.com" && ev.DestinationDetail != "partner.example" {
		t.Errorf("event = %+v", ev)
	}
	// The stand-in device is retired: no seat, no coverage gap.
	tok, err := f.env.DB.CurrentMailAddinToken(ctx, f.tenantA.ID)
	if err != nil || tok == nil || tok.DeviceID != ev.DeviceID {
		t.Fatalf("token = %+v, %v", tok, err)
	}
	live, err := f.env.DB.DeviceCoverageStates(ctx, f.tenantA.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range live {
		if d.ID == ev.DeviceID {
			t.Error("the add-in's stand-in device is counted in the fleet")
		}
	}
	// Tenant B sees none of it.
	if other, _ := f.env.DB.ListEvents(ctx, f.tenantB.ID, store.EventFilter{Channel: "email"}); len(other) != 0 {
		t.Errorf("tenant B sees %d email events", len(other))
	}

	// Rotating revokes the old token at once.
	fresh, _, code := issueAddinToken(t, f, "token-a")
	if code != http.StatusCreated || fresh == secret {
		t.Fatalf("rotate: %d", code)
	}
	if rec := mailCheck(t, f, secret, map[string]any{"mailbox": "a@alpha.example", "body": "x"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("the rotated-out token still checks: %d", rec.Code)
	}
	if rec := mailCheck(t, f, fresh, map[string]any{"mailbox": "a@alpha.example", "body": "lunch?"}); rec.Code != http.StatusOK {
		t.Errorf("the new token: %d", rec.Code)
	}
	// Revoking leaves none.
	if rec := f.do(t, http.MethodDelete, "/api/v1/mail/addin/token", "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec := mailCheck(t, f, fresh, map[string]any{"mailbox": "a@alpha.example"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("a revoked token still checks: %d", rec.Code)
	}
}

func TestAddinAssetsCarryOnlyATokenShapedValue(t *testing.T) {
	f := mailFixture(t)
	secret, _, _ := issueAddinToken(t, f, "token-a")

	rec := f.do(t, http.MethodGet, "/api/v1/mail/addin/assets/launchevent.js?k="+secret, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token":"`+secret+`"`) {
		t.Fatalf("script: %d", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/mail/addin/assets/commands.html?k="+secret, "")
	if !strings.Contains(rec.Body.String(), "launchevent.js?k="+secret) {
		t.Error("the page does not pass its token on to the script")
	}
	rec = f.do(t, http.MethodGet, `/api/v1/mail/addin/assets/commands.html?k=%22%3E%3Cscript%3E`, "")
	if strings.Contains(rec.Body.String(), "<script>") && strings.Contains(rec.Body.String(), `"><script>`) {
		t.Error("a non-token value was written into the page")
	}
	// The mux redirects an uncleaned path; either way nothing outside the
	// add-in's own files is served.
	for _, p := range []string{"/api/v1/mail/addin/assets/../../embed.go", "/api/v1/mail/addin/assets/embed.go", "/api/v1/mail/addin/assets/manifest.xml"} {
		if rec := f.do(t, http.MethodGet, p, ""); rec.Code == http.StatusOK {
			t.Errorf("%s served", p)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/mail/addin/assets/icon-80.png", ""); rec.Code != http.StatusOK {
		t.Errorf("icon: %d", rec.Code)
	}
}
