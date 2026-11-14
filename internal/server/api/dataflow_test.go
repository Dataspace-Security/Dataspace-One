package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// GET /api/v1/analytics/data-flow -- docs/features/05-incident-response-risk.md's
// "Data-flow / lineage visualisation" gap. A rollup of the same events table the
// event list already reads one row at a time, grouped by label, channel, and
// destination, so it takes the same authentication as the event list itself and
// no extra role.

// dataFlowEvent ingests one event for a given tenant, with a risk score
// attached, the way an incident-worthy event actually arrives.
func (f *fixture) dataFlowEvent(t *testing.T, tenant store.Tenant, label, channel, destKind, verdict string, enforced bool, risk int, at time.Time) {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device for tenant %s: %v", tenant.Slug, err)
	}
	_, err = f.env.DB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: at.Truncate(time.Microsecond),
		Channel:    channel, Operation: "file_copy",
		Label: label, DestinationKind: destKind,
		Verdict: verdict, Enforced: enforced,
		Matches:        json.RawMessage(`{}`),
		DedupeKey:      uuid.NewString(),
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return risk, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func (f *fixture) dataFlow(t *testing.T, token, query string) map[string]any {
	t.Helper()
	path := "/api/v1/analytics/data-flow"
	if query != "" {
		path += "?" + query
	}
	rec := f.do(t, http.MethodGet, path, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func dataFlowEdges(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	list, ok := body["edges"].([]any)
	if !ok {
		t.Fatalf("no edges array in %v", body)
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, e.(map[string]any))
	}
	return out
}

func TestDataFlowAggregatesByLabelChannelDestination(t *testing.T) {
	f := newFixture(t)
	f.dataFlowEvent(t, f.tenantA, "RESTRICTED", "usb", "removable", "log", false, 40, time.Now())
	f.dataFlowEvent(t, f.tenantA, "RESTRICTED", "usb", "removable", "block", true, 90, time.Now())

	edges := dataFlowEdges(t, f.dataFlow(t, "token-a", ""))
	if len(edges) != 1 {
		t.Fatalf("got %d edge(s), want 1", len(edges))
	}
	e := edges[0]
	if e["label"] != "RESTRICTED" || e["channel"] != "usb" || e["destination_kind"] != "removable" {
		t.Errorf("edge identity = %v", e)
	}
	if e["events"].(float64) != 2 {
		t.Errorf("events = %v, want 2", e["events"])
	}
	if e["blocked"].(float64) != 1 {
		t.Errorf("blocked = %v, want 1", e["blocked"])
	}
	if e["max_risk"].(float64) != 90 {
		t.Errorf("max_risk = %v, want 90", e["max_risk"])
	}
}

func TestDataFlowSinceNarrowsTheWindow(t *testing.T) {
	f := newFixture(t)
	f.dataFlowEvent(t, f.tenantA, "CONFIDENTIAL", "print", "printer", "log", false, 10,
		time.Now().Add(-120*24*time.Hour))
	f.dataFlowEvent(t, f.tenantA, "CONFIDENTIAL", "print", "printer", "log", false, 15,
		time.Now().Add(-time.Hour))

	// QueryEscape: in a non-UTC host timezone the RFC3339 value carries a
	// `+` offset, and an unescaped `+` in a query string decodes to a space
	// (URL form-encoding), so the handler would see "… 05:30" and reject it.
	since := time.Now().Add(-24 * time.Hour).Format(time.RFC3339Nano)
	edges := dataFlowEdges(t, f.dataFlow(t, "token-a", "since="+url.QueryEscape(since)))
	if len(edges) != 1 || edges[0]["events"].(float64) != 1 {
		t.Fatalf("got %v, want exactly one edge with events=1", edges)
	}

	all := dataFlowEdges(t, f.dataFlow(t, "token-a", ""))
	if len(all) != 1 || all[0]["events"].(float64) != 2 {
		t.Fatalf("got %v with no since, want events=2 -- the default is the whole history", all)
	}
}

func TestDataFlowRejectsAMalformedSince(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/analytics/data-flow?since=yesterday", "token-a")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 -- a window silently ignored would describe recent "+
			"activity while the caller believes they are looking at all of it", rec.Code)
	}
}

func TestDataFlowDoesNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	f.dataFlowEvent(t, f.tenantA, "SECRET", "cloud_sync", "cloud", "log", false, 50, time.Now())

	edges := dataFlowEdges(t, f.dataFlow(t, "token-b", ""))
	if len(edges) != 0 {
		t.Errorf("tenant B sees %d edge(s) from tenant A's events: %v", len(edges), edges)
	}
}

func TestDataFlowNeedsCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/analytics/data-flow", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// An analyst -- not just admin/auditor -- can see the rollup: it aggregates the
// same events an analyst can already read one row at a time on the Events page.
func TestDataFlowIsVisibleToAnAnalyst(t *testing.T) {
	f := newFixture(t)
	f.dataFlowEvent(t, f.tenantA, "RESTRICTED", "usb", "removable", "log", false, 20, time.Now())

	rec := f.do(t, http.MethodGet, "/api/v1/analytics/data-flow", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Errorf("analyst: status = %d, want 200", rec.Code)
	}
}
