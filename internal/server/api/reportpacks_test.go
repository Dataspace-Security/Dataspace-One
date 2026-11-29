package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

func reportPackFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithOptions(t, func(o *api.Options) {
		o.ConsoleURL = "https://dlp.example.in/app"
		o.ReportPacks = reportpack.New(storetest.Start(t).DB,
			compliance.New(compliance.NewRegistry(), nil), reportpack.Options{})
	})
}

func lastWeek() (string, string) {
	to := time.Now().UTC().AddDate(0, 0, -1)
	return to.AddDate(0, 0, -6).Format(time.DateOnly), to.Format(time.DateOnly)
}

func TestReportPacksGenerateListAndDownload(t *testing.T) {
	f := reportPackFixture(t)
	from, to := lastWeek()

	rec := f.postJSON(t, "/api/v1/report-packs", "token-a-analyst",
		map[string]any{"framework_ids": []string{"dpdp"}, "from": from, "to": to})
	if rec.Code != http.StatusForbidden {
		t.Errorf("analyst generating a pack: %d, want 403", rec.Code)
	}

	rec = f.postJSON(t, "/api/v1/report-packs", "token-a-auditor",
		map[string]any{"framework_ids": []string{"sebi-cscrf", "irdai-ics"}, "from": from, "to": to})
	if rec.Code != http.StatusCreated {
		t.Fatalf("auditor generating packs: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		Packs []map[string]any `json:"packs"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if len(created.Packs) != 2 {
		t.Fatalf("created %d packs, want 2", len(created.Packs))
	}

	rec = f.do(t, http.MethodGet, "/api/v1/report-packs", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d", rec.Code)
	}
	var listed struct {
		Packs []map[string]any `json:"packs"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&listed)
	if len(listed.Packs) != 2 {
		t.Fatalf("history lists %d packs, want 2", len(listed.Packs))
	}
	p := listed.Packs[0]
	for _, key := range []string{"id", "framework_id", "framework_name", "period_from", "period_to",
		"generated_at", "generated_by_email", "trigger", "summary", "size_bytes", "sha256", "emailed_to"} {
		if _, ok := p[key]; !ok {
			t.Errorf("history row is missing %q: %v", key, p)
		}
	}
	if p["generated_by_email"] != "auditor@alpha.example" || p["trigger"] != "on_demand" ||
		p["period_from"] != from || p["period_to"] != to {
		t.Errorf("history row = %v", p)
	}
	if _, leaked := p["pdf"]; leaked {
		t.Error("the history listing carries the PDF")
	}

	id := p["id"].(string)
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/"+id+"/pdf", "token-a-auditor")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" ||
		!bytes.HasPrefix(rec.Body.Bytes(), []byte("%PDF-1.4")) {
		t.Fatalf("download: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("X-Content-SHA256") != p["sha256"] {
		t.Error("the download's hash header does not match the history's")
	}

	// Another tenant cannot fetch it, and does not see it.
	if rec := f.do(t, http.MethodGet, "/api/v1/report-packs/"+id+"/pdf", "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B downloading A's pack: %d, want 404", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs", "token-b")
	if strings.Contains(rec.Body.String(), id) {
		t.Error("tenant B's history lists tenant A's pack")
	}

	var audited int
	if err := f.env.AdminConn(t).QueryRow(context.Background(), `
		select count(*) from audit_log where tenant_id = $1
		  and action in ('report_pack.generate', 'report_pack.download')`, f.tenantA.ID).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 2 {
		t.Errorf("%d audit entries for a generation and a download, want 2", audited)
	}
}

func TestReportPacksRefuseABadRequest(t *testing.T) {
	f := reportPackFixture(t)
	for name, body := range map[string]map[string]any{
		"unknown framework": {"framework_ids": []string{"sox"}, "from": "2026-01-01", "to": "2026-01-31"},
		"bad date":          {"framework_ids": []string{"dpdp"}, "from": "January", "to": "2026-01-31"},
		"future":            {"framework_ids": []string{"dpdp"}, "from": "2026-01-01", "to": "2999-01-31"},
	} {
		if rec := f.postJSON(t, "/api/v1/report-packs", "token-a", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400 (%s)", name, rec.Code, rec.Body)
		}
	}

	plain := newFixture(t)
	from, to := lastWeek()
	if rec := plain.postJSON(t, "/api/v1/report-packs", "token-a",
		map[string]any{"framework_ids": []string{"dpdp"}, "from": from, "to": to}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without a report pack service: %d, want 503", rec.Code)
	}
}

func TestReportPackFrameworksListTheNewIndianPacks(t *testing.T) {
	f := reportPackFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/report-packs/frameworks", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("frameworks: %d", rec.Code)
	}
	body := rec.Body.String()
	for _, id := range []string{"dpdp", "rbi-csf", "cert-in", "iso-27001", "pci-dss", "gdpr", "hipaa", "sebi-cscrf", "irdai-ics"} {
		if !strings.Contains(body, `"`+id+`"`) {
			t.Errorf("frameworks list is missing %s", id)
		}
	}
	if !strings.Contains(body, `"mail_configured":false`) {
		t.Errorf("mail_configured should be false with no mailer: %s", body)
	}
}

func TestReportSchedulesAreAdminWritten(t *testing.T) {
	f := reportPackFixture(t)
	body := map[string]any{"name": "Monthly RBI", "framework_ids": []string{"rbi-csf"},
		"cadence": "monthly", "delivery": "email", "recipients": []string{"CISO@alpha.example", "ciso@alpha.example"}}

	if rec := f.postJSON(t, "/api/v1/report-schedules", "token-a-auditor", body); rec.Code != http.StatusForbidden {
		t.Errorf("auditor creating a schedule: %d, want 403", rec.Code)
	}
	rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin creating a schedule: %d %s", rec.Code, rec.Body)
	}
	var sc struct {
		ID         string    `json:"id"`
		Recipients []string  `json:"recipients"`
		NextRunAt  time.Time `json:"next_run_at"`
		Enabled    bool      `json:"enabled"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&sc)
	if len(sc.Recipients) != 1 || sc.Recipients[0] != "ciso@alpha.example" || !sc.Enabled {
		t.Errorf("schedule = %+v, want one lower-cased recipient, enabled", sc)
	}
	if next := sc.NextRunAt.UTC(); next.Day() != 1 || next.Hour() != reportpack.RunHour || !next.After(time.Now()) {
		t.Errorf("next run %s is not the next first-of-month at %02d:00 UTC", sc.NextRunAt, reportpack.RunHour)
	}

	for name, bad := range map[string]map[string]any{
		"email without recipients": {"name": "x", "framework_ids": []string{"dpdp"}, "cadence": "weekly", "delivery": "email"},
		"bad cadence":              {"name": "x", "framework_ids": []string{"dpdp"}, "cadence": "daily", "delivery": "download"},
		"bad address":              {"name": "x", "framework_ids": []string{"dpdp"}, "cadence": "weekly", "delivery": "email", "recipients": []string{"not an address"}},
		"no name":                  {"name": " ", "framework_ids": []string{"dpdp"}, "cadence": "weekly", "delivery": "download"},
	} {
		if rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}

	// Auditors read schedules; tenant B does not see A's.
	if rec := f.do(t, http.MethodGet, "/api/v1/report-schedules", "token-a-auditor"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), sc.ID) {
		t.Errorf("auditor listing schedules: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/report-schedules", "token-b"); strings.Contains(rec.Body.String(), sc.ID) {
		t.Error("tenant B lists tenant A's schedule")
	}

	upd := map[string]any{"name": "Quarterly RBI", "framework_ids": []string{"rbi-csf", "cert-in"},
		"cadence": "quarterly", "delivery": "download", "enabled": false}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/report-schedules/"+sc.ID, "token-b", upd); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B updating A's schedule: %d, want 404", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/report-schedules/"+sc.ID, "token-a", upd)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cadence":"quarterly"`) ||
		!strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/report-schedules/"+sc.ID, "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor deleting: %d, want 403", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/report-schedules/"+sc.ID, "token-a"); rec.Code != http.StatusNoContent {
		t.Errorf("delete: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/report-schedules/"+uuid.NewString(), "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("deleting an unknown schedule: %d, want 404", rec.Code)
	}
}

// RP-3: Run now produces the schedule's packs at once, delivered as the
// schedule delivers them, and leaves its next run where it was.
func TestAReportScheduleCanBeRunNow(t *testing.T) {
	f := reportPackFixture(t)
	create := func(body map[string]any) (string, string) {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create schedule: %d %s", rec.Code, rec.Body)
		}
		var sc struct {
			ID        string `json:"id"`
			NextRunAt string `json:"next_run_at"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&sc)
		return sc.ID, sc.NextRunAt
	}
	id, next := create(map[string]any{"name": "Weekly DPDP", "framework_ids": []string{"dpdp", "rbi-csf"},
		"cadence": "weekly", "delivery": "download"})

	if rec := f.postJSON(t, "/api/v1/report-schedules/"+id+"/run", "token-a-auditor", nil); rec.Code != http.StatusForbidden {
		t.Errorf("auditor running a schedule: %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/report-schedules/"+id+"/run", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B running A's schedule: %d, want 404", rec.Code)
	}
	before := f.countAudit(t, "report_schedule.run")
	rec := f.postJSON(t, "/api/v1/report-schedules/"+id+"/run", "token-a", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("run now: %d %s", rec.Code, rec.Body)
	}
	var ran struct {
		Packs         []map[string]any `json:"packs"`
		DeliveryError *string          `json:"delivery_error"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&ran)
	if len(ran.Packs) != 2 || ran.DeliveryError != nil {
		t.Fatalf("run now = %d packs, delivery error %v; want 2 and none", len(ran.Packs), ran.DeliveryError)
	}
	if ran.Packs[0]["trigger"] != "scheduled" || ran.Packs[0]["generated_by_email"] != "admin@alpha.example" {
		t.Errorf("pack = %v, want a scheduled pack generated by the admin", ran.Packs[0])
	}
	if got := f.countAudit(t, "report_schedule.run") - before; got != 1 {
		t.Errorf("wrote %d report_schedule.run rows, want 1", got)
	}
	list := f.do(t, http.MethodGet, "/api/v1/report-schedules", "token-a").Body.String()
	if !strings.Contains(list, next) {
		t.Errorf("the next run moved: want %s in %s", next, list)
	}

	// An emailed schedule with no mail relay still saves the packs, and says
	// why they were not sent.
	id, _ = create(map[string]any{"name": "Emailed", "framework_ids": []string{"dpdp"},
		"cadence": "monthly", "delivery": "email", "recipients": []string{"ciso@alpha.example"}})
	rec = f.postJSON(t, "/api/v1/report-schedules/"+id+"/run", "token-a", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("run now (email): %d %s", rec.Code, rec.Body)
	}
	ran.DeliveryError = nil
	_ = json.NewDecoder(rec.Body).Decode(&ran)
	if len(ran.Packs) != 1 || ran.DeliveryError == nil || !strings.Contains(*ran.DeliveryError, "saved for download") {
		t.Errorf("run now (email) = %d packs, delivery error %v", len(ran.Packs), ran.DeliveryError)
	}
}
