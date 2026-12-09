package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/reports"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Reports (PRD 19): built-in and custom reports, exports, saved reports,
// visibility, sharing and schedules, against a real database.

func (f *fixture) putJSON(t *testing.T, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func reportPeriod() (string, string) {
	to := time.Now().UTC().AddDate(0, 0, -1)
	return to.AddDate(0, 0, -29).Format(time.DateOnly), to.Format(time.DateOnly)
}

// seedReportIncident adds an incident to a tenant, created daysAgo days ago.
func seedReportIncident(t *testing.T, f *fixture, tenant store.Tenant, severity, status string, daysAgo int, breached bool) {
	t.Helper()
	created := time.Now().UTC().AddDate(0, 0, -daysAgo)
	due := created.Add(72 * time.Hour)
	if breached {
		due = created.Add(time.Hour)
	}
	var resolved *time.Time
	if status == "resolved" {
		r := created.Add(48 * time.Hour)
		resolved = &r
	}
	if _, err := f.env.AdminConn(t).Exec(context.Background(), `
		insert into incidents (id, tenant_id, dedupe_key, status, severity, risk_score, channel,
		                       first_seen, last_seen, created_at, updated_at, sla_due_at, resolved_at)
		values ($1, $2, $3, $4, $5, 50, 'usb', $6, $6, $6, $6, $7, $8)`,
		uuid.New(), tenant.ID, uuid.NewString(), status, severity, created, due, resolved); err != nil {
		t.Fatalf("seed incident: %v", err)
	}
}

func reportAuditCount(t *testing.T, f *fixture, tenant store.Tenant, action string) int {
	t.Helper()
	var n int
	if err := f.env.AdminConn(t).QueryRow(context.Background(),
		`select count(*) from audit_log where tenant_id = $1 and action = $2`, tenant.ID, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Every built-in report runs against the real schema, compared with the
// previous period: each one's SQL is exercised, not just validated.
func TestEveryBuiltinReportRunsAgainstTheSchema(t *testing.T) {
	f := newFixture(t)
	seedReportIncident(t, f, f.tenantA, "high", "new", 3, true)
	seedReportIncident(t, f, f.tenantA, "low", "resolved", 5, false)
	from, to := reportPeriod()

	rec := f.do(t, http.MethodGet, "/api/v1/reports/catalog", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("catalog: %d %s", rec.Code, rec.Body)
	}
	var cat struct {
		Builtins []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"builtins"`
		Datasets []map[string]any `json:"datasets"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&cat)
	if len(cat.Builtins) != 16 || len(cat.Datasets) < 10 {
		t.Fatalf("catalog has %d reports and %d datasets", len(cat.Builtins), len(cat.Datasets))
	}
	// No SQL expression leaves the server.
	if strings.Contains(rec.Body.String(), "coalesce(") || strings.Contains(rec.Body.String(), "\"expr\"") {
		t.Error("the catalogue carries SQL")
	}

	for _, b := range cat.Builtins {
		rec := f.postJSON(t, "/api/v1/reports/run", "token-a-auditor",
			map[string]any{"builtin_id": b.ID, "from": from, "to": to, "compare": true})
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", b.ID, rec.Code, rec.Body)
			continue
		}
		var out struct {
			Previous *struct{ From, To string } `json:"previous"`
			Metrics  []struct {
				ID       string   `json:"id"`
				Value    *float64 `json:"value"`
				Previous *float64 `json:"previous"`
				Delta    *float64 `json:"delta"`
				Snapshot bool     `json:"snapshot"`
			} `json:"metrics"`
			Sections []map[string]any `json:"sections"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&out)
		if out.Previous == nil || len(out.Metrics) == 0 || len(out.Sections) == 0 {
			t.Errorf("%s: incomplete output", b.ID)
		}
		if b.ID == "incident_trends" {
			for _, m := range out.Metrics {
				if m.ID == "opened" && (m.Value == nil || *m.Value != 2 || m.Previous == nil || *m.Previous != 0 ||
					m.Delta == nil || *m.Delta != 2) {
					t.Errorf("incidents opened = %+v, want 2 now, 0 before, +2", m)
				}
			}
		}
		if b.ID == "open_incidents" {
			for _, m := range out.Metrics {
				if m.ID == "overdue" && (m.Value == nil || *m.Value != 1 || !m.Snapshot || m.Previous != nil) {
					t.Errorf("overdue = %+v, want 1, a snapshot not compared", m)
				}
			}
		}
	}

	// An analyst has no export.read: no reports.
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/catalog", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst catalogue: %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/reports/run", "token-a-analyst",
		map[string]any{"builtin_id": "posture"}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst run: %d, want 403", rec.Code)
	}
}

func TestCustomReportGroupsFiltersAndStaysInItsTenant(t *testing.T) {
	f := newFixture(t)
	seedReportIncident(t, f, f.tenantA, "high", "new", 2, false)
	seedReportIncident(t, f, f.tenantA, "high", "new", 4, true)
	seedReportIncident(t, f, f.tenantA, "low", "new", 6, false)
	seedReportIncident(t, f, f.tenantB, "high", "new", 2, false)
	from, to := reportPeriod()

	rec := f.postJSON(t, "/api/v1/reports/run", "token-a", map[string]any{
		"from": from, "to": to, "compare": true,
		"spec": map[string]any{
			"dataset": "incidents", "group_by": []string{"severity"},
			"aggregates": []map[string]any{{"fn": "count"}, {"fn": "pct_true", "column": "sla_breached"}},
			"filters":    []map[string]any{{"column": "status", "op": "in", "value": []string{"new", "triaged"}}},
			"sort":       []map[string]any{{"key": "count", "desc": true}},
			"chart":      "bar",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("custom run: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Metrics []struct {
			ID    string   `json:"id"`
			Value *float64 `json:"value"`
		} `json:"metrics"`
		Sections []struct {
			Result struct {
				Columns []struct{ ID string } `json:"columns"`
				Rows    [][]any               `json:"rows"`
			} `json:"result"`
		} `json:"sections"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&out)
	rows := out.Sections[0].Result.Rows
	if len(rows) != 2 || rows[0][0] != "high" || rows[0][1] != 2.0 || rows[0][2] != 50.0 || rows[1][0] != "low" {
		t.Errorf("grouped rows = %v (tenant B's incident must not count)", rows)
	}
	if out.Metrics[0].ID != "rows" || out.Metrics[0].Value == nil || *out.Metrics[0].Value != 3 {
		t.Errorf("rows metric = %+v", out.Metrics[0])
	}

	// The device list is the caller's own fleet only.
	rec = f.postJSON(t, "/api/v1/reports/run", "token-a", map[string]any{
		"spec": map[string]any{"dataset": "devices", "columns": []string{"hostname", "os"}}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alpha-laptop") ||
		strings.Contains(rec.Body.String(), "beta-laptop") {
		t.Errorf("devices: %d %s", rec.Code, rec.Body)
	}

	// Unregistered identifiers are refused before any SQL runs.
	for _, spec := range []map[string]any{
		{"dataset": "users"},
		{"dataset": "devices", "columns": []string{"hostname", "tenant_id"}},
		{"dataset": "devices", "filters": []map[string]any{{"column": "hostname); delete from devices; --", "op": "eq", "value": "x"}}},
		{"dataset": "devices", "group_by": []string{"os"}, "aggregates": []map[string]any{{"fn": "sum", "column": "hostname"}}},
		{"dataset": "dlp_events"}, // the event store needs a period; with none given the default applies, so this one runs
	} {
		rec := f.postJSON(t, "/api/v1/reports/run", "token-a", map[string]any{"spec": spec})
		if spec["dataset"] == "dlp_events" {
			if rec.Code != http.StatusOK {
				t.Errorf("events with the default period: %d %s", rec.Code, rec.Body)
			}
			continue
		}
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", spec, rec.Code)
		}
	}
}

func TestPrivateReportsAreInvisibleToOthers(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/reports/saved", "token-a", map[string]any{
		"name": "My incidents", "visibility": "private",
		"spec": map[string]any{"dataset": "incidents", "group_by": []string{"severity"}},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	saved := decode(t, rec.Body)
	id := saved["id"].(string)
	if reportAuditCount(t, f, f.tenantA, "report.create") != 1 {
		t.Error("save not audited")
	}

	// The owner sees it.
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/saved/"+id, "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("owner get: %d", rec.Code)
	}
	// Another reader in the same workspace does not, not even to export it.
	for _, path := range []string{"/api/v1/reports/saved/" + id, "/api/v1/reports/saved/" + id + "/export?format=csv"} {
		if rec := f.do(t, http.MethodGet, path, "token-a-auditor"); rec.Code != http.StatusNotFound {
			t.Errorf("auditor %s: %d, want 404", path, rec.Code)
		}
	}
	rec = f.do(t, http.MethodGet, "/api/v1/reports/saved", "token-a-auditor")
	if strings.Contains(rec.Body.String(), id) {
		t.Error("a private report is listed to someone else")
	}
	if rec := f.putJSON(t, "/api/v1/reports/saved/"+id, "token-a-auditor", map[string]any{
		"name": "Taken", "visibility": "workspace", "spec": map[string]any{"dataset": "devices"}}); rec.Code != http.StatusNotFound {
		t.Errorf("auditor update of a private report: %d, want 404", rec.Code)
	}
	// Nor does another workspace.
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/saved/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B: %d, want 404", rec.Code)
	}

	// Shared with the auditor role, the auditor sees it but cannot change it.
	rec = f.putJSON(t, "/api/v1/reports/saved/"+id, "token-a", map[string]any{
		"name": "Incidents by severity", "visibility": "roles", "roles": []string{"auditor"},
		"spec": map[string]any{"dataset": "incidents", "group_by": []string{"severity"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("share with roles: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/saved/"+id, "token-a-auditor"); rec.Code != http.StatusOK {
		t.Errorf("auditor with the role: %d, want 200", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/reports/saved/"+id, "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor delete: %d, want 403", rec.Code)
	}
	if rec := f.putJSON(t, "/api/v1/reports/saved/"+id, "token-a", map[string]any{
		"name": "x", "visibility": "roles", "roles": []string{"no-such-role"},
		"spec": map[string]any{"dataset": "devices"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown role: %d, want 400", rec.Code)
	}

	// Workspace-wide: still invisible to another workspace.
	rec = f.putJSON(t, "/api/v1/reports/saved/"+id, "token-a", map[string]any{
		"name": "Incidents by severity", "visibility": "workspace",
		"spec": map[string]any{"dataset": "incidents", "group_by": []string{"severity"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("share with workspace: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/saved", "token-b"); strings.Contains(rec.Body.String(), id) {
		t.Error("tenant B lists tenant A's report")
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/reports/saved/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B delete: %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/reports/saved/"+id, "token-a"); rec.Code != http.StatusNoContent {
		t.Errorf("owner delete: %d", rec.Code)
	}
}

func readSheet(t *testing.T, b []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("xlsx is not a zip: %v", err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, _ := f.Open()
			data, _ := io.ReadAll(rc)
			rc.Close()
			if err := xml.Unmarshal(data, new(struct{})); err != nil {
				t.Fatalf("%s does not parse: %v", name, err)
			}
			return string(data)
		}
	}
	t.Fatalf("no %s in the workbook", name)
	return ""
}

func TestReportExportsInEveryFormatAreAudited(t *testing.T) {
	f := newFixture(t)
	seedReportIncident(t, f, f.tenantA, "high", "new", 2, false)
	from, to := reportPeriod()

	for _, format := range []string{"csv", "xlsx", "pdf"} {
		rec := f.do(t, http.MethodGet, "/api/v1/reports/builtin/open_incidents/export?format="+format+
			"&from="+from+"&to="+to+"&compare=true", "token-a-auditor")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", format, rec.Code, rec.Body)
		}
		if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "."+format) {
			t.Errorf("%s disposition = %q", format, cd)
		}
		body := rec.Body.Bytes()
		switch format {
		case "csv":
			if !strings.Contains(string(body), "Open incidents") {
				t.Error("csv lacks the section")
			}
		case "xlsx":
			sheet := readSheet(t, body, "xl/worksheets/sheet3.xml")
			if !strings.Contains(sheet, "alpha-laptop") && !strings.Contains(sheet, "high") {
				t.Errorf("open incidents sheet lacks the incident: %s", sheet)
			}
		case "pdf":
			if !bytes.HasPrefix(body, []byte("%PDF-")) {
				t.Error("not a PDF")
			}
		}
	}
	if n := reportAuditCount(t, f, f.tenantA, "report.export"); n != 3 {
		t.Errorf("exports audited %d times, want 3", n)
	}

	// An unsaved custom report exports by POST.
	rec := f.postJSON(t, "/api/v1/reports/export", "token-a", map[string]any{
		"format": "xlsx", "spec": map[string]any{"dataset": "devices", "columns": []string{"hostname", "os"}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("custom export: %d %s", rec.Code, rec.Body)
	}
	if sheet := readSheet(t, rec.Body.Bytes(), "xl/worksheets/sheet2.xml"); !strings.Contains(sheet, "alpha-laptop") ||
		strings.Contains(sheet, "beta-laptop") {
		t.Errorf("custom export sheet = %s", sheet)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/builtin/posture/export?format=docx", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown format: %d", rec.Code)
	}
}

func TestReportShareLinksAndSchedules(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/reports/saved", "token-a", map[string]any{
		"name": "Weekly posture", "builtin_id": "posture", "visibility": "workspace"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("save builtin: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	from, to := reportPeriod()

	// Sharing is an owner's or admin's.
	if rec := f.postJSON(t, "/api/v1/reports/saved/"+id+"/share", "token-a-auditor",
		map[string]any{"format": "csv"}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor share: %d, want 403", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/reports/saved/"+id+"/share", "token-a",
		map[string]any{"format": "pdf", "from": from, "to": to, "compare": true, "days": 7, "label": "Board pack"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("share: %d %s", rec.Code, rec.Body)
	}
	shared := decode(t, rec.Body)
	path := shared["path"].(string)
	link := shared["link"].(map[string]any)
	if !strings.HasPrefix(path, "/public/reports/") {
		t.Fatalf("path = %s", path)
	}

	// Redeemed without a session; the download is audited.
	rec = f.do(t, http.MethodGet, path, "")
	if rec.Code != http.StatusOK || !bytes.HasPrefix(rec.Body.Bytes(), []byte("%PDF-")) || rec.Header().Get("X-Content-SHA256") == "" {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Header())
	}
	if reportAuditCount(t, f, f.tenantA, "report.link_download") != 1 || reportAuditCount(t, f, f.tenantA, "report.link_create") != 1 {
		t.Error("link creation and download not audited")
	}
	// The file is listed and downloadable in the console too.
	rec = f.do(t, http.MethodGet, "/api/v1/reports/files?report="+id, "token-a-auditor")
	var files struct {
		Files []struct {
			ID      string `json:"id"`
			Trigger string `json:"trigger"`
		} `json:"files"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&files)
	if len(files.Files) != 1 || files.Files[0].Trigger != "share" {
		t.Fatalf("files = %+v", files)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/files/"+files.Files[0].ID, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B download: %d, want 404", rec.Code)
	}
	// Revoked, it stops at once.
	if rec := f.postJSON(t, "/api/v1/reports/links/"+link["id"].(string)+"/revoke", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, path, ""); rec.Code != http.StatusGone {
		t.Errorf("revoked link: %d, want 410", rec.Code)
	}

	// A schedule that emails the file, run now.
	if rec := f.postJSON(t, "/api/v1/reports/schedules", "token-a-auditor", map[string]any{
		"report_id": id, "cadence": "weekly", "delivery": "email", "format": "xlsx",
		"recipients": []string{"board@alpha.example"}}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor schedule: %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/reports/schedules", "token-a", map[string]any{
		"report_id": id, "cadence": "weekly", "delivery": "email", "format": "xlsx"}); rec.Code != http.StatusBadRequest {
		t.Errorf("email with no recipients: %d, want 400", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/reports/schedules", "token-a", map[string]any{
		"report_id": id, "cadence": "weekly", "delivery": "email", "format": "xlsx",
		"recipients": []string{"Board@Alpha.example"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("schedule: %d %s", rec.Code, rec.Body)
	}
	sc := decode(t, rec.Body)
	before := f.mailer.count()
	rec = f.postJSON(t, "/api/v1/reports/schedules/"+sc["id"].(string)+"/run", "token-a", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("run now: %d %s", rec.Code, rec.Body)
	}
	if f.mailer.count() != before+1 {
		t.Fatalf("mail sent %d, want 1", f.mailer.count()-before)
	}
	last, _ := f.mailer.last()
	if last.To != "board@alpha.example" || !strings.Contains(last.Subject, "Weekly posture") {
		t.Errorf("mail = %+v", last)
	}
	if reportAuditCount(t, f, f.tenantA, "report_schedule.run") != 1 || reportAuditCount(t, f, f.tenantA, "report_schedule.create") != 1 {
		t.Error("schedule create/run not audited")
	}
	// Tenant B cannot see or run it.
	if rec := f.postJSON(t, "/api/v1/reports/schedules/"+sc["id"].(string)+"/run", "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B run: %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/reports/schedules", "token-b"); strings.Contains(rec.Body.String(), sc["id"].(string)) {
		t.Error("tenant B lists tenant A's schedule")
	}
}

// The schedule pass claims a due schedule once, produces its file for the
// period that just ended and moves the next run forward.
func TestDueReportScheduleRunsOnceOnThePass(t *testing.T) {
	var svc *reports.Service
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		svc = reports.New(env.DB, reports.Options{})
		o.Reports = svc
	})
	rec := f.postJSON(t, "/api/v1/reports/saved", "token-a", map[string]any{
		"name": "Open incidents", "builtin_id": "open_incidents"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	rec = f.postJSON(t, "/api/v1/reports/schedules", "token-a", map[string]any{
		"report_id": id, "cadence": "monthly", "delivery": "download", "format": "csv"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("schedule: %d %s", rec.Code, rec.Body)
	}
	scID := decode(t, rec.Body)["id"].(string)
	ctx := context.Background()
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(ctx,
		`update saved_report_schedules set next_run_at = now() - interval '1 hour' where id = $1`, scID); err != nil {
		t.Fatal(err)
	}
	if err := svc.RunDue(ctx); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if err := svc.RunDue(ctx); err != nil {
		t.Fatalf("second pass: %v", err)
	}
	var files int
	var next time.Time
	var lastErr string
	if err := conn.QueryRow(ctx, `select count(*) from saved_report_runs where schedule_id = $1 and trigger = 'scheduled'`, scID).
		Scan(&files); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `select next_run_at, last_error from saved_report_schedules where id = $1`, scID).
		Scan(&next, &lastErr); err != nil {
		t.Fatal(err)
	}
	if files != 1 || !next.After(time.Now()) || lastErr != "" {
		t.Errorf("files = %d, next run %v, last error %q; want one file and a future run", files, next, lastErr)
	}
}

// A report link served beside the console reaches the API, not the page
// shell (console.go's apiPrefixes).
func TestReportLinksReachTheAPIBesideTheConsole(t *testing.T) {
	console, err := api.ConsoleHandler(consoleDir(t))
	if err != nil {
		t.Fatal(err)
	}
	apiHit := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	rec := httptest.NewRecorder()
	api.WithConsole(apiHit, console).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/public/reports/abc", nil))
	if rec.Code != http.StatusTeapot {
		t.Errorf("a report link went to the console (%d), not the API", rec.Code)
	}
}
