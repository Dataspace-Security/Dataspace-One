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

// Build package p1 (the Overview): GET /api/v1/posture (G2, GA5),
// GET /api/v1/destinations/top (G5), GET /api/v1/enforcement/by-os (GA7) and
// the G1/G3 fields on GET /api/v1/summary?range=.

type postureBody struct {
	Score   int `json:"score"`
	Max     int `json:"max"`
	Factors []struct {
		Key      string `json:"key"`
		Points   int    `json:"points"`
		Max      int    `json:"max"`
		Measured bool   `json:"measured"`
		Detail   string `json:"detail"`
	} `json:"factors"`
	QuickWins []struct {
		Key  string `json:"key"`
		Gain int    `json:"gain"`
	} `json:"quick_wins"`
	Band       string  `json:"band"`
	Formula    string  `json:"formula"`
	Previous   *int    `json:"previous"`
	PreviousOn *string `json:"previous_on"`
	Change     *int    `json:"change"`
	History    []struct {
		Day          string `json:"day"`
		Score        *int   `json:"score"`
		DevicesFleet *int   `json:"devices_fleet"`
		Live         bool   `json:"live"`
	} `json:"history"`
	RequestsPendingSeries []int `json:"requests_pending_series"`
}

func getPosture(t *testing.T, f *fixture, token string) (int, postureBody) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/posture", token)
	var b postureBody
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, b
}

func utcToday() time.Time {
	n := time.Now().UTC()
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
}

func TestPostureIsFourPartsOf25WithLastWeeksScore(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	code, p := getPosture(t, f, "token-a")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if p.Max != 100 || len(p.Factors) != 4 {
		t.Fatalf("max %d, factors %d", p.Max, len(p.Factors))
	}
	sum := 0
	for _, fa := range p.Factors {
		if fa.Max != 25 {
			t.Errorf("%s max = %d", fa.Key, fa.Max)
		}
		sum += fa.Points
	}
	if sum != p.Score {
		t.Errorf("parts sum to %d, score %d", sum, p.Score)
	}
	// One enrolled device, no policy, nothing open, no Patcher: only the
	// SLA part (nothing late) earns its 25.
	if p.Score != 25 {
		t.Errorf("score = %d, want 25: %+v", p.Score, p.Factors)
	}
	if p.Formula == "" || p.Band == "" {
		t.Errorf("formula %q band %q, want both", p.Formula, p.Band)
	}
	if p.Previous != nil || p.Change != nil {
		t.Errorf("no snapshot a week ago, yet previous %v change %v", p.Previous, p.Change)
	}
	if len(p.History) != 7 || !p.History[6].Live || p.History[6].Score == nil || *p.History[6].DevicesFleet != 1 {
		t.Errorf("history = %+v, want 7 days ending with today's live figures (fleet 1)", p.History)
	}
	if len(p.QuickWins) == 0 {
		t.Error("no quick win named for a 25/100 workspace")
	}

	// A stored score seven days ago becomes "previous".
	weekAgo := utcToday().AddDate(0, 0, -7)
	if _, err := f.env.DB.PutPostureSnapshot(ctx, store.PostureSnapshot{
		TenantID: f.tenantA.ID, TakenOn: weekAgo, Score: 10, DevicesProtected: 0, DevicesFleet: 1,
	}); err != nil {
		t.Fatal(err)
	}
	_, p = getPosture(t, f, "token-a")
	if p.Previous == nil || *p.Previous != 10 || p.Change == nil || *p.Change != 15 ||
		p.PreviousOn == nil || *p.PreviousOn != weekAgo.Format(time.DateOnly) {
		t.Errorf("previous %v on %v change %v, want 10 on %s and +15", p.Previous, p.PreviousOn, p.Change, weekAgo.Format(time.DateOnly))
	}
}

func TestPostureIsTenantScopedAndRoleAware(t *testing.T) {
	f := newFixture(t)
	if _, err := f.env.DB.PutPostureSnapshot(context.Background(), store.PostureSnapshot{
		TenantID: f.tenantA.ID, TakenOn: utcToday().AddDate(0, 0, -7), Score: 90,
	}); err != nil {
		t.Fatal(err)
	}
	if code, b := getPosture(t, f, "token-b"); code != http.StatusOK || b.Previous != nil {
		t.Errorf("tenant B: status %d previous %v, want 200 and none of A's snapshot", code, b.Previous)
	}
	// Every role reads the score, as it reads the summary and GET /home.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		code, b := getPosture(t, f, token)
		if code != http.StatusOK || b.Previous == nil || *b.Previous != 90 {
			t.Errorf("%s: status %d previous %v", token, code, b.Previous)
		}
		// The pending-requests history follows the pending queue's gate.
		wantSeries := token != "token-a-auditor"
		if got := b.RequestsPendingSeries != nil; got != wantSeries {
			t.Errorf("%s: requests series present %v, want %v", token, got, wantSeries)
		}
	}
	if code, _ := getPosture(t, f, ""); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d", code)
	}
}

func TestPostureSnapshotIsTakenOnceADay(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	if taken, err := f.server.TakePostureSnapshot(ctx, f.tenantA.ID, now); err != nil || !taken {
		t.Fatalf("first: %v %v", taken, err)
	}
	if taken, err := f.server.TakePostureSnapshot(ctx, f.tenantA.ID, now); err != nil || taken {
		t.Fatalf("second the same day: %v %v, want a no-op", taken, err)
	}
	f.server.PosturePass(ctx, now) // every other tenant
	snaps, err := f.env.DB.PostureSnapshotsSince(ctx, f.tenantB.ID, utcToday())
	if err != nil || len(snaps) != 1 || snaps[0].Score != 25 || snaps[0].DevicesFleet != 1 {
		t.Errorf("tenant B after a pass: %+v (err %v), want one snapshot of 25 with a fleet of 1", snaps, err)
	}
}

func p1Ingest(t *testing.T, f *fixture, tenant store.Tenant, channel, kind, detail string, ago time.Duration) {
	t.Helper()
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v", err)
	}
	if _, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: time.Now().Add(-ago),
		Channel: channel, Operation: "file_copy", DestinationKind: kind, DestinationDetail: detail,
		Verdict: "log", DedupeKey: uuid.NewString(), Severity: "low",
	}, func(int) (int, json.RawMessage) { return 10, nil }); err != nil {
		t.Fatal(err)
	}
}

func TestTopDestinationsEndpoint(t *testing.T) {
	f := newFixture(t)
	p1Ingest(t, f, f.tenantA, "usb", "removable", "SanDisk Ultra 64GB", time.Hour)
	p1Ingest(t, f, f.tenantA, "usb", "removable", "SanDisk Ultra 64GB", 2*time.Hour)
	p1Ingest(t, f, f.tenantA, "browser_upload", "personal", "drive.google.com", 3*24*time.Hour)
	p1Ingest(t, f, f.tenantB, "email", "external", "gmail.com", time.Hour)

	var body struct {
		Range        string `json:"range"`
		Total        int    `json:"total"`
		Destinations []struct {
			Label   string `json:"label"`
			Kind    string `json:"kind"`
			Channel string `json:"channel"`
			Count   int    `json:"count"`
		} `json:"destinations"`
	}
	rec := f.do(t, http.MethodGet, "/api/v1/destinations/top?range=7d", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Total != 3 || len(body.Destinations) != 2 || body.Destinations[0].Label != "SanDisk Ultra 64GB" ||
		body.Destinations[0].Count != 2 || body.Destinations[0].Kind != "removable" {
		t.Errorf("7d = %+v", body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/destinations/top?range=24h", "token-a")
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Total != 2 || len(body.Destinations) != 1 {
		t.Errorf("24h = %+v, want only the USB copies", body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/destinations/top?range=7d", "token-b")
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Total != 1 || body.Destinations[0].Label != "gmail.com" {
		t.Errorf("tenant B sees %+v", body)
	}
	for _, q := range []string{"?range=90d", "?limit=0", "?limit=51", "?limit=x"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/destinations/top"+q, "token-a"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, rec.Code)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/destinations/top", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d", rec.Code)
	}
}

func TestEnforcementByOSEndpoint(t *testing.T) {
	f := newFixture(t)
	if _, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: f.tenantA.ID, MachineID: "lin-1", Hostname: "lin-1", OS: "linux",
	}); err != nil {
		t.Fatal(err)
	}
	var body struct {
		ByOS []struct {
			OS          string `json:"os"`
			Devices     int    `json:"devices"`
			CanBlock    int    `json:"can_block"`
			RecordsOnly int    `json:"records_only"`
			Reason      string `json:"reason"`
		} `json:"by_os"`
	}
	rec := f.do(t, http.MethodGet, "/api/v1/enforcement/by-os", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	got := map[string]int{}
	for _, r := range body.ByOS {
		switch r.OS {
		case "windows":
			// No signed minifilter: records only, and says why.
			if r.Devices != 1 || r.CanBlock != 0 || r.RecordsOnly != 1 || r.Reason == "" {
				t.Errorf("windows = %+v", r)
			}
		case "linux":
			// fanotify blocks without a shim.
			if r.Devices != 1 || r.CanBlock != 1 || r.RecordsOnly != 0 || r.Reason != "" {
				t.Errorf("linux = %+v", r)
			}
		}
		got[r.OS] = r.Devices
	}
	if len(got) != 2 {
		t.Errorf("by_os = %+v, want windows and linux", body.ByOS)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/enforcement/by-os", "token-b")
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if len(body.ByOS) != 1 || body.ByOS[0].OS != "windows" {
		t.Errorf("tenant B = %+v, want its own single windows device", body.ByOS)
	}
}

func TestSummaryRangeCarriesTheChannelSplitAndMTTR(t *testing.T) {
	f := newFixture(t)
	p1Ingest(t, f, f.tenantA, "email", "external", "gmail.com", time.Hour)
	p1Ingest(t, f, f.tenantA, "print", "printer", "HP", time.Hour)
	p1Ingest(t, f, f.tenantA, "email", "external", "gmail.com", 7*24*time.Hour+time.Hour)

	rec := f.do(t, http.MethodGet, "/api/v1/summary?range=7d", "token-a")
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"events_series_by_channel", "events_series_prev", "events_prev",
		"mttr_hours", "mttr_hours_prev", "mttr_series", "incidents_resolved"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("summary?range=7d lacks %q", key)
		}
	}
	var s struct {
		ByChannel map[string][]int `json:"events_series_by_channel"`
		Prev      int              `json:"events_prev"`
		MTTR      *float64         `json:"mttr_hours"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &s)
	if s.ByChannel["email"][6] != 1 || s.ByChannel["other"][6] != 1 || s.Prev != 1 || s.MTTR != nil {
		t.Errorf("split %v prev %d mttr %v", s.ByChannel, s.Prev, s.MTTR)
	}
	// O10 (round 4): 30 days compares with the 30 days before it too, so
	// the KPI strip can say "vs previous 30 days": the event 7 days ago is
	// in this window, one 40 days ago in the previous one.
	p1Ingest(t, f, f.tenantA, "usb", "removable", "SanDisk", 40*24*time.Hour)
	rec = f.do(t, http.MethodGet, "/api/v1/summary?range=30d", "token-a")
	var m struct {
		Events int   `json:"events_day"`
		Prev   int   `json:"events_prev"`
		Series []int `json:"events_series_prev"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Events != 3 || m.Prev != 1 || len(m.Series) != 30 {
		t.Errorf("30d events %d prev %d (%d buckets), want 3, 1 and 30", m.Events, m.Prev, len(m.Series))
	}

	// The default summary keeps its shape.
	rec = f.do(t, http.MethodGet, "/api/v1/summary", "token-a")
	raw = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	if _, ok := raw["events_series_by_channel"]; ok {
		t.Error("the default summary grew the range fields")
	}
}
