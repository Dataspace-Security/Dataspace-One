package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// GET /api/v1/usage and GET /api/v1/usage/export -- the Usage & quotas page.
// A rollup of tables every other page already reads, so it takes the same
// authentication as those pages and no extra role.

// usageEvent ingests one event for a tenant at a given time, on its first
// device, with optional evidence bytes.
func (f *fixture) usageEvent(t *testing.T, tenant store.Tenant, channel, verdict string, at time.Time, evidence []byte) {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device for tenant %s: %v", tenant.Slug, err)
	}
	_, err = f.env.DB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: at.Truncate(time.Microsecond),
		Channel:    channel, Operation: "file_copy",
		Verdict:   verdict,
		Matches:   json.RawMessage(`{}`),
		Evidence:  evidence,
		DedupeKey: uuid.NewString(),
	}, func(int) (int, json.RawMessage) { return 10, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func (f *fixture) usage(t *testing.T, token, query string) map[string]any {
	t.Helper()
	path := "/api/v1/usage"
	if query != "" {
		path += "?" + query
	}
	rec := f.do(t, http.MethodGet, path, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func usageDaysOf(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	list, ok := body["events_per_day"].([]any)
	if !ok {
		t.Fatalf("no events_per_day array in %v", body)
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, e.(map[string]any))
	}
	return out
}

func usageSum(days []map[string]any, key string) float64 {
	var n float64
	for _, d := range days {
		n += d[key].(float64)
	}
	return n
}

// seedUsage puts a known shape of events into both tenants: tenant A has
// three events today (one block), two three days ago (one quarantine), and
// one ten days ago; tenant B has five today. Noon, so that "N days ago" never
// crosses a UTC day boundary whatever the test machine's clock says, and
// today's three within one minute so the peak rows have a known answer.
func seedUsage(t *testing.T, f *fixture) {
	t.Helper()
	now := time.Now().UTC()
	noon := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, time.UTC)
	if now.Before(noon) {
		noon = noon.Add(-24 * time.Hour)
	}
	f.usageEvent(t, f.tenantA, "usb", "log", noon, nil)
	f.usageEvent(t, f.tenantA, "usb", "block", noon.Add(10*time.Second), nil)
	f.usageEvent(t, f.tenantA, "clipboard", "allow", noon.Add(20*time.Second), []byte("masked evidence"))
	f.usageEvent(t, f.tenantA, "usb", "quarantine", noon.AddDate(0, 0, -3), nil)
	f.usageEvent(t, f.tenantA, "print", "log", noon.AddDate(0, 0, -3), nil)
	f.usageEvent(t, f.tenantA, "email", "log", noon.AddDate(0, 0, -10), nil)
	for range 5 {
		f.usageEvent(t, f.tenantB, "usb", "block", noon, nil)
	}
}

func TestUsageBucketsEventsPerDayWithinTheWindow(t *testing.T) {
	f := newFixture(t)
	seedUsage(t, f)

	body := f.usage(t, "token-a", "days=7")
	if body["days"] != float64(7) {
		t.Errorf("days = %v, want 7", body["days"])
	}
	days := usageDaysOf(t, body)
	if len(days) != 7 {
		t.Fatalf("got %d day rows, want 7 (one per calendar day, zero or not)", len(days))
	}
	// The ten-day-old event is outside a 7-day window; tenant B's five never
	// belong here at all.
	if got := usageSum(days, "total"); got != 5 {
		t.Errorf("7-day total = %v, want 5", got)
	}
	if got := usageSum(days, "would_block"); got != 2 {
		t.Errorf("7-day would_block = %v, want 2 (block + quarantine, enforced or not)", got)
	}
	// Chronological, ending today (UTC).
	last := days[len(days)-1]["day"].(string)
	if today := time.Now().UTC().Format("2006-01-02"); last != today {
		t.Errorf("last day = %s, want today (%s)", last, today)
	}
	if days[0]["day"].(string) >= last {
		t.Errorf("days are not in chronological order: %s .. %s", days[0]["day"], last)
	}

	// 30 days takes the older one in.
	days30 := usageDaysOf(t, f.usage(t, "token-a", "days=30"))
	if len(days30) != 30 {
		t.Fatalf("got %d day rows, want 30", len(days30))
	}
	if got := usageSum(days30, "total"); got != 6 {
		t.Errorf("30-day total = %v, want 6", got)
	}

	// Absent defaults to 30.
	if body := f.usage(t, "token-a", ""); body["days"] != float64(30) {
		t.Errorf("default days = %v, want 30", body["days"])
	}
}

func TestUsageCountsByChannelAndStandingFigures(t *testing.T) {
	f := newFixture(t)
	seedUsage(t, f)

	body := f.usage(t, "token-a", "days=30")

	channels := map[string]float64{}
	for _, c := range body["by_channel"].([]any) {
		row := c.(map[string]any)
		channels[row["channel"].(string)] = row["events"].(float64)
	}
	want := map[string]float64{"usb": 3, "clipboard": 1, "print": 1, "email": 1}
	for ch, n := range want {
		if channels[ch] != n {
			t.Errorf("by_channel[%s] = %v, want %v", ch, channels[ch], n)
		}
	}
	if len(channels) != len(want) {
		t.Errorf("by_channel = %v, want exactly %v", channels, want)
	}

	seats := body["seats"].(map[string]any)
	if seats["used"] != float64(1) {
		t.Errorf("seats.used = %v, want 1 (the fixture's one live device)", seats["used"])
	}
	// The fixture is unlicensed, so the cap comes from tenants.seat_limit,
	// which self-serve sign-up gave every tenant with a default of 25.
	if seats["max"] != float64(25) || seats["left"] != float64(24) || seats["source"] != "tenant" {
		t.Errorf("seats = %v, want max 25, left 24 from the tenant's seat limit", seats)
	}

	ret := body["retention"].(map[string]any)
	if ret["event_days"] != float64(400) || ret["is_default"] != true {
		t.Errorf("retention = %v, want the shipped 400-day default flagged as default", ret)
	}
	if age, _ := ret["oldest_event_days"].(float64); age < 9 || age > 11 {
		t.Errorf("retention.oldest_event_days = %v, want about 10", ret["oldest_event_days"])
	}

	edm := body["edm"].(map[string]any)
	if edm["datasets"] != float64(0) || edm["limit"] != nil || edm["max_rows_per_dataset"] != float64(200000) {
		t.Errorf("edm = %v", edm)
	}

	apiLimit := body["api"].(map[string]any)
	if apiLimit["limit_per_minute"] != float64(600) || apiLimit["peak_per_minute"] != nil {
		t.Errorf("api = %v, want the 600/min default and a null peak", apiLimit)
	}
	if ingest := body["ingest"].(map[string]any); ingest["throttle_drops_events"] != false {
		t.Errorf("ingest = %v, want throttle_drops_events false", ingest)
	}
}

func TestUsageQuotasComeFromTheServersOwnLimits(t *testing.T) {
	f := newFixture(t)
	seedUsage(t, f)

	body := f.usage(t, "token-a", "days=7")
	quotas := map[string]map[string]any{}
	for _, q := range body["quotas"].([]any) {
		row := q.(map[string]any)
		quotas[row["id"].(string)] = row
	}

	ev := quotas["evidence_bytes"]
	if ev["limit"] != float64(16<<10) || ev["real"] != true {
		t.Errorf("evidence quota = %v, want the 16 KiB ingest cap marked real", ev)
	}
	if ev["peak"] != float64(len("masked evidence")) || ev["state"] != "ok" {
		t.Errorf("evidence peak/state = %v/%v, want 15/ok", ev["peak"], ev["state"])
	}

	if q := quotas["events_per_minute"]; q["limit"] != float64(250000) || q["real"] != true || q["peak"] != float64(3) {
		t.Errorf("events_per_minute = %v, want limit 250000, real, peak 3 (three events within one minute today)", q)
	}
	if q := quotas["bundle_bytes"]; q["limit"] != float64(5<<20) || q["peak"] != float64(0) {
		t.Errorf("bundle_bytes = %v, want the 5 MiB cap and no bundle yet", q)
	}
	if q := quotas["webhook_deliveries_per_minute"]; q["limit"] != float64(48) || q["peak"] != nil {
		t.Errorf("webhook quota = %v, want 8 batches x 6 passes and a null peak", q)
	}

	// Rows for which this server enforces nothing say so with a null limit
	// and an ok state, never a number somebody could plan against.
	for _, id := range []string{"events_per_device_hour", "event_cursors", "members"} {
		q := quotas[id]
		if q == nil {
			t.Fatalf("quota %s missing from %v", id, body["quotas"])
		}
		if q["limit"] != nil || q["real"] != false || q["state"] != "ok" {
			t.Errorf("%s = %v, want null limit, real false, state ok", id, q)
		}
	}
	// Measured all the same: four human accounts in tenant A, one device
	// that sent three events in one hour.
	if q := quotas["members"]; q["peak"] != float64(4) {
		t.Errorf("members peak = %v, want 4", q["peak"])
	}
	if q := quotas["events_per_device_hour"]; q["peak"] != float64(3) {
		t.Errorf("events_per_device_hour peak = %v, want 3", q["peak"])
	}
}

func TestUsageIsReadableByEveryRoleAndScopedToTheTenant(t *testing.T) {
	f := newFixture(t)
	seedUsage(t, f)

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		days := usageDaysOf(t, f.usage(t, token, "days=7"))
		if got := usageSum(days, "total"); got != 5 {
			t.Errorf("%s: total = %v, want tenant A's 5", token, got)
		}
	}

	// Tenant B sees its own five and nothing of A's.
	days := usageDaysOf(t, f.usage(t, "token-b", "days=7"))
	if got := usageSum(days, "total"); got != 5 {
		t.Errorf("token-b: total = %v, want 5", got)
	}
	if got := usageSum(days, "would_block"); got != 5 {
		t.Errorf("token-b: would_block = %v, want 5", got)
	}

	if rec := f.do(t, http.MethodGet, "/api/v1/usage", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated = %d, want 401", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/usage/export", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated export = %d, want 401", rec.Code)
	}
}

func TestUsageRefusesWindowsThePageDoesNotOffer(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{"days=14", "days=0", "days=abc", "days=-7"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/usage?"+q, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", q, rec.Code)
		}
		if rec := f.do(t, http.MethodGet, "/api/v1/usage/export?"+q, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("export %s = %d, want 400", q, rec.Code)
		}
	}
}

func TestUsageExportIsOneCSVRowPerDay(t *testing.T) {
	f := newFixture(t)
	seedUsage(t, f)

	rec := f.do(t, http.MethodGet, "/api/v1/usage/export?days=7", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("export = %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("Content-Type = %q, want text/csv", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `usage-7d.csv`) {
		t.Errorf("Content-Disposition = %q, want the usage-7d.csv filename", cd)
	}

	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if lines[0] != "day,total,would_block" {
		t.Errorf("header = %q", lines[0])
	}
	if len(lines) != 8 {
		t.Fatalf("got %d lines, want a header and 7 day rows: %q", len(lines), lines)
	}
	var total, block int
	for _, line := range lines[1:] {
		cols := strings.Split(line, ",")
		if len(cols) != 3 {
			t.Fatalf("row %q does not have 3 columns", line)
		}
		n, err := strconv.Atoi(cols[1])
		if err != nil {
			t.Fatalf("row %q: %v", line, err)
		}
		b, err := strconv.Atoi(cols[2])
		if err != nil {
			t.Fatalf("row %q: %v", line, err)
		}
		total, block = total+n, block+b
	}
	if total != 5 || block != 2 {
		t.Errorf("CSV totals = %d/%d, want 5 events and 2 would-block for tenant A alone", total, block)
	}
}
