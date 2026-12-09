package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func (f *fixture) postCSV(t *testing.T, target, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "text/csv")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// PRD 33 end to end: a directory export is imported, the enrolled device it
// names counts as covered, the others count as machines with no agent, a
// dismissal removes one from the estate across sources, and nothing reaches
// another tenant.
func TestUnmanagedDiscoveryEndToEnd(t *testing.T) {
	f := newFixture(t)
	dev := f.deviceOf(t, f.tenantA)
	enrolledHost := strings.ToUpper(strings.Split(dev.Hostname, ".")[0]) + ".corp.example.com"

	csv := "Name,DNSHostName,OperatingSystem,Department\n" +
		"x," + enrolledHost + ",Windows 11,Finance\n" +
		"FIN-LT-900,fin-lt-900.corp.example.com,Windows 11,Finance\n" +
		"PRN-01,prn-01.corp.example.com,,Facilities\n" +
		"=EVIL(),,Linux,=HYPERLINK(\"x\")\n"
	if rec := f.postCSV(t, "/api/v1/discovery/import", "token-a-analyst", csv); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst import = %d", rec.Code)
	}
	rec := f.postCSV(t, "/api/v1/discovery/import", "token-a", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["imported"] != float64(4) || got["new_without_agent"] != float64(3) {
		t.Fatalf("import result %v", got)
	}

	estate := func(token string) map[string]any {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/discovery/estate", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("estate = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["total"].(map[string]any)
	}
	tot := estate("token-a-auditor")
	if tot["known"] != float64(4) || tot["no_agent"] != float64(3) || tot["coverage_percent"] != float64(25) {
		t.Fatalf("estate %v", tot)
	}

	// Dismiss the printer; it leaves the estate.
	list := f.do(t, http.MethodGet, "/api/v1/discovery/assets?unmanaged=1", "token-a")
	var printer string
	for _, a := range decode(t, list.Body)["assets"].([]any) {
		m := a.(map[string]any)
		if m["host_key"] == "prn-01" {
			printer = m["id"].(string)
		}
	}
	if printer == "" {
		t.Fatal("printer not listed as unmanaged")
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/discovery/assets/"+printer+"/state", "token-a",
		map[string]any{"state": "dismissed"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("dismiss without a reason = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/discovery/assets/"+printer+"/state", "token-a",
		map[string]any{"state": "dismissed", "reason": "network printer"}); rec.Code != http.StatusOK {
		t.Fatalf("dismiss = %d %s", rec.Code, rec.Body)
	}
	if tot := estate("token-a"); tot["known"] != float64(3) || tot["no_agent"] != float64(2) {
		t.Fatalf("after dismissal %v", tot)
	}
	// A second source naming the dismissed printer does not bring it back.
	if rec := f.postCSV(t, "/api/v1/discovery/import", "token-a", "Hostname,MAC\nprn-01,AA-BB-CC-00-11-22\n"); rec.Code != http.StatusOK {
		t.Fatalf("second import = %d", rec.Code)
	}
	if tot := estate("token-a"); tot["known"] != float64(3) {
		t.Fatalf("the dismissed printer came back: %v", tot)
	}

	// The export is for deployment tools, and cannot carry a formula.
	exp := f.do(t, http.MethodGet, "/api/v1/discovery/unmanaged.csv", "token-a")
	if exp.Code != http.StatusOK || !strings.Contains(exp.Body.String(), "fin-lt-900.corp.example.com") ||
		strings.Contains(exp.Body.String(), "prn-01") || strings.Contains(exp.Body.String(), "\n=") ||
		strings.Contains(exp.Body.String(), ",=") {
		t.Fatalf("export:\n%s", exp.Body)
	}

	// Tenant B sees none of it.
	if tot := estate("token-b"); tot["no_agent"] != float64(0) {
		t.Fatalf("tenant A's machines reached tenant B: %v", tot)
	}
}
