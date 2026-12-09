package api_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func (f *fixture) rawPut(t *testing.T, path, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// PRD 45 branding and metering: the partner brands itself, its customer sees
// "managed by" and the logo (served as an image and nothing else), an
// unlinked workspace sees neither, and usage is metered per customer, per
// day at its peak, for the partner (JSON and CSV) and for the customer.
func TestPartnerBrandingAndMetering(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db := f.env.DB
	if err := db.SetPartner(ctx, f.tenantB.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	var staffID string
	if err := f.env.AdminConn(t).QueryRow(ctx, `select id::text from users where tenant_id = $1 and email = 'admin@beta.example'`,
		f.tenantB.ID).Scan(&staffID); err != nil {
		t.Fatal(err)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/partner/staff/"+staffID, "token-b",
		map[string]any{"role": "partner_admin", "all_customers": true}); rec.Code != http.StatusOK {
		t.Fatalf("staff = %d", rec.Code)
	}

	for _, bad := range []map[string]any{
		{"display_name": "Acme", "support_url": "http://acme.example"},
		{"display_name": "Acme", "support_email": "not an address"},
		{"display_name": "Acme", "support_phone": "<script>"},
	} {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/partner/branding", "token-b", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("branding %v = %d", bad, rec.Code)
		}
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/partner/branding", "token-b", map[string]any{
		"display_name": "Acme MSSP", "support_email": "soc@acme.example", "support_url": "https://acme.example/help",
	}); rec.Code != http.StatusOK {
		t.Fatalf("branding = %d %s", rec.Code, rec.Body)
	}
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	if rec := f.rawPut(t, "/api/v1/partner/branding/logo", "token-b", svg); rec.Code != http.StatusBadRequest {
		t.Fatalf("svg logo = %d", rec.Code)
	}
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)
	if rec := f.rawPut(t, "/api/v1/partner/branding/logo", "token-b", png); rec.Code != http.StatusOK {
		t.Fatalf("png logo = %d %s", rec.Code, rec.Body)
	}
	if rec := f.rawPut(t, "/api/v1/partner/branding/logo", "token-b", append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 70<<10)...)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized logo = %d", rec.Code)
	}

	// Before a link, A sees no partner and cannot fetch the logo.
	logoPath := "/api/v1/partner-logo/" + f.tenantB.ID.String()
	if rec := f.do(t, http.MethodGet, logoPath, "token-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("unlinked logo = %d", rec.Code)
	}
	code := decode(t, f.sendJSON(t, http.MethodPost, "/api/v1/partner-access/codes", "token-a",
		map[string]any{"max_role": "auditor"}).Body)["code"].(string)
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/partner/links", "token-b", map[string]any{"code": code}); rec.Code != http.StatusOK {
		t.Fatalf("link = %d", rec.Code)
	}

	managed := f.do(t, http.MethodGet, "/api/v1/managed-by", "token-a-analyst")
	if managed.Code != http.StatusOK || !strings.Contains(managed.Body.String(), "Acme MSSP") ||
		!strings.Contains(managed.Body.String(), "soc@acme.example") || !strings.Contains(managed.Body.String(), `"has_logo":true`) {
		t.Fatalf("managed-by = %d %s", managed.Code, managed.Body)
	}
	logo := f.do(t, http.MethodGet, logoPath, "token-a-analyst")
	if logo.Code != http.StatusOK || logo.Header().Get("Content-Type") != "image/png" ||
		logo.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(logo.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("logo = %d %v", logo.Code, logo.Header())
	}

	// Metering: two readings in one day keep the peak.
	if _, err := db.RecordPartnerUsage(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordPartnerUsage(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	usage := f.do(t, http.MethodGet, "/api/v1/partner/usage", "token-b")
	if usage.Code != http.StatusOK || !strings.Contains(usage.Body.String(), f.tenantA.Slug) ||
		!strings.Contains(usage.Body.String(), `"days_metered":1`) {
		t.Fatalf("usage = %d %s", usage.Code, usage.Body)
	}
	csvRec := f.do(t, http.MethodGet, "/api/v1/partner/usage?format=csv", "token-b")
	if csvRec.Code != http.StatusOK || !strings.HasPrefix(csvRec.Body.String(), "customer,workspace,days_metered") {
		t.Fatalf("usage csv = %d %s", csvRec.Code, csvRec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/partner/usage?month=2026-13", "token-b"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad month = %d", rec.Code)
	}
	mine := f.do(t, http.MethodGet, "/api/v1/partner-access/usage?partner="+f.tenantB.ID.String(), "token-a")
	if mine.Code != http.StatusOK || !strings.Contains(mine.Body.String(), `"days_metered":1`) {
		t.Fatalf("customer usage = %d %s", mine.Code, mine.Body)
	}

	// Revoked: the branding and logo leave A.
	if rec := f.do(t, http.MethodDelete, "/api/v1/partner-access/"+f.tenantB.ID.String(), "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/managed-by", "token-a"); strings.Contains(rec.Body.String(), "Acme MSSP") {
		t.Fatal("a revoked partner is still shown as managing")
	}
	if rec := f.do(t, http.MethodGet, logoPath, "token-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("revoked logo = %d", rec.Code)
	}
}
