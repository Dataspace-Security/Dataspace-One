package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// --- Employee notice ------------------------------------------------------------

func TestNoticeSettingsArePublishedByAnAdmin(t *testing.T) {
	f := reportPackFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/notice", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("analyst reading notice settings: %d", rec.Code)
	}
	got := decode(t, rec.Body)
	if got["published"] != false || got["url"] != "https://dlp.example.in/notice/"+f.tenantA.Slug {
		t.Errorf("default settings = %v", got)
	}

	body := map[string]any{"published": true, "contact_email": "Privacy@Alpha.example", "extra_text": "Questions go to the DPO."}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst publishing: %d, want 403", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice", "token-a",
		map[string]any{"published": true, "contact_email": "nope"}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad contact: %d, want 400", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice", "token-a",
		map[string]any{"published": true, "extra_text": strings.Repeat("x", 1001)}); rec.Code != http.StatusBadRequest {
		t.Errorf("long text: %d, want 400", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/notice", "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin publishing: %d %s", rec.Code, rec.Body)
	}
	got = decode(t, rec.Body)
	if got["published"] != true || got["contact_email"] != "privacy@alpha.example" {
		t.Errorf("saved settings = %v", got)
	}
}

// TestPublicNoticeIsNoOracle: the public page answers an unknown slug, an
// unpublished workspace and a malformed slug identically, and names a
// workspace only once it has published -- with nothing beyond its name,
// contact, text and retention.
func TestPublicNoticeIsNoOracle(t *testing.T) {
	f := reportPackFixture(t)
	ctx := context.Background()

	generic := func(path string) string {
		t.Helper()
		rec := f.do(t, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		if rec.Header().Get("Cache-Control") != "public, max-age=300" ||
			!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") ||
			rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("GET %s headers = %v", path, rec.Header())
		}
		return rec.Body.String()
	}
	unknown := generic("/notice/no-such-workspace-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8])
	unpublished := generic("/notice/" + f.tenantB.Slug)
	malformed := generic("/notice/NOT%20a%20slug!")
	if unknown != unpublished || unknown != malformed {
		t.Error("an unknown slug, an unpublished workspace and a malformed slug do not get the same page")
	}
	for _, want := range []string{"What DSS ONE records on this device", "policy events", "keystrokes",
		"browsing history", "location", "screen", "processes", "Ask your IT or security team"} {
		if !strings.Contains(unknown, want) {
			t.Errorf("generic notice is missing %q", want)
		}
	}
	if strings.Contains(unknown, f.tenantB.Name) {
		t.Error("the generic page names the unpublished workspace")
	}

	if err := f.env.DB.SetNoticeSettings(ctx, f.tenantA.ID, store.NoticeSettings{
		Published: true, ContactEmail: "privacy@alpha.example", ExtraText: "Our DPO is <b>Asha</b>.",
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.PutRetentionSettings(ctx, store.RetentionSettings{
		TenantID: f.tenantA.ID, EventDays: 180, EvidenceDays: 30, IncidentDays: 730,
	}); err != nil {
		t.Fatal(err)
	}
	page := generic("/notice/" + f.tenantA.Slug)
	for _, want := range []string{f.tenantA.Name, "mailto:privacy@alpha.example", "180 days", "30 days", "2 years",
		"Our DPO is &lt;b&gt;Asha&lt;/b&gt;."} {
		if !strings.Contains(page, want) {
			t.Errorf("published notice is missing %q", want)
		}
	}
	for _, leaked := range []string{"admin@alpha.example", "analyst@alpha.example", "alpha-laptop",
		f.tenantA.ID.String(), "<b>Asha</b>"} {
		if strings.Contains(page, leaked) {
			t.Errorf("published notice contains %q", leaked)
		}
	}
}

func TestRetentionListsEveryDataClass(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/retention", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("retention: %d", rec.Code)
	}
	var body struct {
		Classes []struct {
			Key           string `json:"key"`
			Field         string `json:"field"`
			SetDays       *int   `json:"set_days"`
			DefaultDays   *int   `json:"default_days"`
			EffectiveDays *int   `json:"effective_days"`
			PlanCapDays   int    `json:"plan_cap_days"`
			Note          string `json:"note"`
		} `json:"classes"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	byKey := map[string]int{}
	for i, c := range body.Classes {
		byKey[c.Key] = i
		if c.Note == "" {
			t.Errorf("class %s has no note", c.Key)
		}
	}
	for _, key := range []string{"events", "evidence", "incidents", "audit", "false_positive_reports",
		"exception_requests", "adaptive_escalations", "tamper_reports", "report_packs", "lake"} {
		if _, ok := byKey[key]; !ok {
			t.Errorf("retention classes are missing %q", key)
		}
	}
	events := body.Classes[byKey["events"]]
	if events.Field != "event_days" || events.SetDays != nil || events.DefaultDays == nil || *events.DefaultDays != 400 {
		t.Errorf("events class = %+v, want editable, unset, default 400", events)
	}
	audit := body.Classes[byKey["audit"]]
	if audit.Field != "" || audit.EffectiveDays != nil {
		t.Errorf("audit class = %+v, want read-only and kept indefinitely", audit)
	}
	if body.Classes[byKey["false_positive_reports"]].Field != "" {
		t.Error("false-positive reports should follow the event window, not be set on their own")
	}
}

// --- DSAR export ---------------------------------------------------------------

func TestDSARExportCarriesEveryCategoryAndASummary(t *testing.T) {
	f := newFixture(t)
	identifier := "summary-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	rec := f.postJSON(t, "/api/v1/dsar/export?download=1", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Error("?download=1 did not send the export as a file")
	}
	body := decode(t, rec.Body)
	for _, key := range []string{"false_positive_reports", "exception_grants", "adaptive_escalations",
		"incident_tags", "pseudonym_reveals", "tamper_reports", "mail_check_events", "erasures", "summary"} {
		v, ok := body[key]
		if !ok || v == nil {
			t.Errorf("export is missing %q (or it is null)", key)
		}
	}
	summary := body["summary"].(map[string]any)
	if !strings.Contains(summary["text"].(string), "Policy events (what happened, when, on which device and channel): 1") {
		t.Errorf("summary text = %q", summary["text"])
	}

	rec = f.postJSON(t, "/api/v1/dsar/summary.txt", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(rec.Body.String(), "Data held by DSS ONE about "+identifier) {
		t.Errorf("summary.txt: %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/dsar/summary.txt", "token-a-auditor", map[string]any{"identifier": identifier}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor reading the summary: %d, want 403", rec.Code)
	}
}
