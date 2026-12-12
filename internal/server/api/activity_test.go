package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/activity"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Without the archive the records route says so, and the counts still work.
func TestActivityWithoutArchive(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/activity", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("records: %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["enabled"] != false {
		t.Fatalf("enabled = %v, want false", body["enabled"])
	}
	for _, path := range []string{"/api/v1/activity/daily", "/api/v1/devices/" + uuid.NewString() + "/activity/daily"} {
		rec := f.do(t, http.MethodGet, path, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		if body := decode(t, rec.Body); body["archive"] != false {
			t.Fatalf("%s: archive = %v", path, body["archive"])
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/activity/daily?days=0", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("days=0: %d", rec.Code)
	}
}

// With the archive: one tenant's records only, newest first, filtered.
func TestActivityRecordsFromArchive(t *testing.T) {
	f := newFixture(t)
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	arch := activity.NewArchive(st, "test", nil)
	now := time.Now().UTC()
	dev := uuid.New()
	put := func(tenant uuid.UUID, recs ...protocol.Activity) {
		if err := arch.Put(context.Background(), tenant, dev, recs); err != nil {
			t.Fatal(err)
		}
	}
	put(f.tenantA.ID,
		protocol.Activity{ActivityID: "a1", DeviceID: dev.String(), OccurredAt: now.Add(-2 * time.Minute), Channel: "clipboard", Verdict: "allow"},
		protocol.Activity{ActivityID: "a2", DeviceID: dev.String(), OccurredAt: now.Add(-time.Minute), Channel: "usb", Verdict: "block",
			Detectors: []protocol.MatchSummary{{Detector: "pan", Count: 1}}},
	)
	put(f.tenantB.ID, protocol.Activity{ActivityID: "b1", OccurredAt: now, Channel: "usb"})
	f.server.WithActivity(activity.NewReader(st))

	day := now.Format("2006-01-02")
	ids := func(target string) []string {
		t.Helper()
		rec := f.do(t, http.MethodGet, target, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
		}
		var out []string
		for _, r := range decode(t, rec.Body)["records"].([]any) {
			out = append(out, r.(map[string]any)["activity_id"].(string))
		}
		return out
	}
	if got := ids("/api/v1/activity?day=" + day); len(got) != 2 || got[0] != "a2" || got[1] != "a1" {
		t.Fatalf("tenant A's day = %v, want [a2 a1]", got)
	}
	if got := ids("/api/v1/activity?day=" + day + "&device_id=" + dev.String() + "&show=flagged"); len(got) != 1 || got[0] != "a2" {
		t.Fatalf("flagged = %v", got)
	}
	for name, target := range map[string]string{
		"bad day":    "/api/v1/activity?day=today",
		"bad device": "/api/v1/activity?device_id=nope",
		"bad show":   "/api/v1/activity?show=odd",
		"bad offset": "/api/v1/activity?offset=-1",
	} {
		if rec := f.do(t, http.MethodGet, target, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
}

// With no archive the page still lists the operations that became events, in
// the record shape, for a range of days, and says where they came from.
func TestActivityFromEventsWithoutArchive(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v (%d)", err, len(devices))
	}
	eventID := uuid.NewString()
	if _, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
		EventID: eventID, DeviceID: devices[0].ID, OccurredAt: time.Now(),
		Channel: "usb", Operation: "file_copy", ActorUser: "priya@alpha.example",
		ObjectPath: `C:\customers.csv`, Label: "RESTRICTED", Verdict: "block", Enforced: true,
		DedupeKey: "act-" + uuid.NewString(), Severity: "high",
	}, func(int) (int, json.RawMessage) { return 10, nil }); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	weekAgo := time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02")
	rec := f.do(t, http.MethodGet, "/api/v1/activity?from="+weekAgo+"&to="+today, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("range: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	recs, _ := body["records"].([]any)
	if body["enabled"] != false || body["source"] != "events" || len(recs) != 1 {
		t.Fatalf("want one event record from the events source, got %v", body)
	}
	if first, _ := recs[0].(map[string]any); first["event_id"] != eventID || first["channel"] != "usb" {
		t.Fatalf("record %v", recs[0])
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/activity?from="+today+"&to="+today+"&show=clean", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("clean: %d", rec.Code)
	} else if b := decode(t, rec.Body); len(b["records"].([]any)) != 0 {
		t.Fatalf("an event is never clean: %v", b)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/activity?from="+today+"&to=2020-01-01", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("a range that ends first: %d", rec.Code)
	}
}
