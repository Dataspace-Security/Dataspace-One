package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// seedEventAgo stores one blocking event that occurred `ago` before now, with
// no incident, through the same ingest path the agent API uses.
func seedEventAgo(t *testing.T, f *fixture, tenant store.Tenant, ago time.Duration) {
	t.Helper()
	ctx := context.Background()

	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d found)", err, len(devices))
	}
	if _, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID,
		OccurredAt: time.Now().Add(-ago),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: false,
		DedupeKey: "range-" + uuid.NewString(),
		Severity:  "low",
	}, func(int) (int, json.RawMessage) { return 10, nil }); err != nil {
		t.Fatalf("ingest event: %v", err)
	}
}

type rangedSummary struct {
	Range           string `json:"range"`
	EventsDay       int    `json:"events_day"`
	EventsBlockDay  int    `json:"events_block_day"`
	IncidentsOpened int    `json:"incidents_opened"`
	EventsSeries    []int  `json:"events_series"`
	DevicesSeen     int    `json:"devices_seen_today"`
}

func getSummary(t *testing.T, f *fixture, query, token string) (int, rangedSummary, map[string]any) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/summary"+query, token)
	var typed rangedSummary
	var raw map[string]any
	if rec.Code == http.StatusOK {
		body := rec.Body.Bytes()
		if err := json.Unmarshal(body, &typed); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, typed, raw
}

// TestSummaryRangeWidensTheEventWindow: an event from three days ago is
// outside the default day and inside the week, and lands in the right bucket
// of the trend.
func TestSummaryRangeWidensTheEventWindow(t *testing.T) {
	f := newFixture(t)
	seedEventAgo(t, f, f.tenantA, 3*24*time.Hour)
	seedIncident(t, f, f.tenantA, nil) // now, with an incident

	code, day, _ := getSummary(t, f, "?range=24h", "token-a")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if day.Range != "24h" || day.EventsDay != 1 || day.EventsBlockDay != 1 {
		t.Errorf("24h = %+v, want range 24h with 1 event, 1 block", day)
	}
	if len(day.EventsSeries) != 24 || day.EventsSeries[23] != 1 {
		t.Errorf("24h series = %v, want 24 hourly buckets with the event in the last", day.EventsSeries)
	}
	if day.IncidentsOpened != 1 {
		t.Errorf("24h incidents_opened = %d, want 1", day.IncidentsOpened)
	}

	code, week, _ := getSummary(t, f, "?range=7d", "token-a")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if week.Range != "7d" || week.EventsDay != 2 || week.EventsBlockDay != 2 {
		t.Errorf("7d = %+v, want range 7d with 2 events, 2 blocks", week)
	}
	// Oldest first: three days ago is index 7-1-3 from the end, today is last.
	if len(week.EventsSeries) != 7 || week.EventsSeries[3] != 1 || week.EventsSeries[6] != 1 {
		t.Errorf("7d series = %v, want [0 0 0 1 0 0 1]", week.EventsSeries)
	}
	// The window does not redefine fleet health: a device that reported
	// today is one device reporting whatever the range.
	if week.DevicesSeen != day.DevicesSeen {
		t.Errorf("devices_seen_today changed with the range: %d vs %d", week.DevicesSeen, day.DevicesSeen)
	}

	code, month, _ := getSummary(t, f, "?range=30d", "token-a")
	if code != http.StatusOK || month.Range != "30d" || len(month.EventsSeries) != 30 || month.EventsDay != 2 {
		t.Errorf("30d: status %d, %+v", code, month)
	}
}

// TestSummaryWithoutRangeIsUnchanged: no parameter, no new fields -- the
// response the wall display has always read.
func TestSummaryWithoutRangeIsUnchanged(t *testing.T) {
	f := newFixture(t)
	seedEventAgo(t, f, f.tenantA, 3*24*time.Hour)

	code, typed, raw := getSummary(t, f, "", "token-a")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	for _, key := range []string{"range", "events_series", "incidents_opened"} {
		if _, present := raw[key]; present {
			t.Errorf("default summary carries %q; it must not change shape", key)
		}
	}
	if typed.EventsDay != 0 {
		t.Errorf("default events_day = %d, want 0 (the event is three days old)", typed.EventsDay)
	}
}

func TestSummaryRangeRejectsUnknownValues(t *testing.T) {
	f := newFixture(t)
	for _, bad := range []string{"90d", "1h", "week", "24H"} {
		if code, _, _ := getSummary(t, f, "?range="+bad, "token-a"); code != http.StatusBadRequest {
			t.Errorf("range=%q: status %d, want 400", bad, code)
		}
	}
}

func TestSummaryRangeIsTenantScopedAndAuthenticated(t *testing.T) {
	f := newFixture(t)
	seedEventAgo(t, f, f.tenantA, 2*24*time.Hour)

	if code, other, _ := getSummary(t, f, "?range=7d", "token-b"); code != http.StatusOK || other.EventsDay != 0 {
		t.Errorf("tenant B sees %d events over 7d (status %d), want 0", other.EventsDay, code)
	}
	// Every role reads the dashboard; it is the first page after sign-in.
	for _, token := range []string{"token-a-analyst", "token-a-auditor"} {
		if code, mine, _ := getSummary(t, f, "?range=7d", token); code != http.StatusOK || mine.EventsDay != 1 {
			t.Errorf("%s: status %d, events %d; want 200 and 1", token, code, mine.EventsDay)
		}
	}
	if code, _, _ := getSummary(t, f, "?range=7d", ""); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: status %d, want 401", code)
	}
}
