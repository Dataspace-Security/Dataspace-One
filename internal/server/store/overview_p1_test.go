package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Build package p1 (the Overview): G1 channel split and previous period, G3
// time to resolve, G5 top destinations, GA5 pending requests per day, GA7
// capability per OS, and the G2 daily posture snapshot.

func p1Event(t *testing.T, tenant store.Tenant, device store.Device, channel, kind, detail string, at time.Time, incident bool) *uuid.UUID {
	t.Helper()
	res, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: at.Truncate(time.Microsecond),
		Channel:    channel, Operation: "file_copy",
		DestinationKind: kind, DestinationDetail: detail,
		Verdict: "log", DedupeKey: uuid.NewString(), Severity: "low",
		CreateIncident: incident,
	}, func(int) (int, json.RawMessage) { return 40, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return res.IncidentID
}

func TestSummaryRangeSplitsTheTrendByChannel(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "p1-channels")
	other := newTenant(t, "p1-channels-other")
	device := dataFlowDevice(t, tenant, "p1-ch")
	otherDevice := dataFlowDevice(t, other, "p1-ch-o")
	now := time.Now()

	p1Event(t, tenant, device, "browser_upload", "personal", "drive.google.com", now.Add(-time.Hour), false)
	p1Event(t, tenant, device, "usb", "removable", "SanDisk", now.Add(-2*time.Hour), false)
	p1Event(t, tenant, device, "removable", "removable", "Kingston", now.Add(-3*time.Hour), false)
	p1Event(t, tenant, device, "ai_response", "external", "claude.ai", now.Add(-26*time.Hour), false)
	p1Event(t, tenant, device, "clipboard", "", "", now.Add(-27*time.Hour), false)
	// The week before: two events, one of them in the same weekday slot.
	p1Event(t, tenant, device, "email", "external", "gmail.com", now.Add(-7*24*time.Hour-time.Hour), false)
	p1Event(t, tenant, device, "email", "external", "gmail.com", now.Add(-8*24*time.Hour-time.Hour), false)
	// Another tenant's event never shows.
	p1Event(t, other, otherDevice, "usb", "removable", "X", now.Add(-time.Hour), false)

	s, err := testDB.GetSummaryRange(ctx, tenant.ID, now, store.SummaryRangeWeek)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.EventsSeriesByChannel["browser"][6]; got != 1 {
		t.Errorf("browser today = %d, want 1", got)
	}
	if got := s.EventsSeriesByChannel["usb"][6]; got != 2 {
		t.Errorf("usb today = %d, want 2 (usb + removable)", got)
	}
	if got := s.EventsSeriesByChannel["ai"][5]; got != 1 {
		t.Errorf("ai yesterday = %d, want 1", got)
	}
	if got := s.EventsSeriesByChannel["other"][5]; got != 1 {
		t.Errorf("other yesterday = %d, want 1", got)
	}
	// The six series add up to the total trend, bucket for bucket.
	for i, total := range s.EventsSeries {
		sum := 0
		for _, c := range store.SummaryChannels {
			sum += s.EventsSeriesByChannel[c][i]
		}
		if sum != total {
			t.Errorf("bucket %d: channels sum to %d, events_series says %d", i, sum, total)
		}
	}
	if s.EventsPrev != 2 || s.EventsSeriesPrev[6] != 1 || s.EventsSeriesPrev[5] != 1 {
		t.Errorf("previous = %d %v, want 2 with one in each of the last two slots", s.EventsPrev, s.EventsSeriesPrev)
	}
}

func TestSummaryRangeMedianTimeToResolve(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "p1-mttr")
	device := dataFlowDevice(t, tenant, "p1-mttr")
	now := time.Now()

	if s, err := testDB.GetSummaryRange(ctx, tenant.ID, now, store.SummaryRangeWeek); err != nil || s.MTTRHours != nil {
		t.Fatalf("no resolved incident: mttr %v (err %v), want null", s.MTTRHours, err)
	}
	for _, ago := range []time.Duration{2 * time.Hour, 10 * time.Hour, 30 * time.Hour} {
		id := p1Event(t, tenant, device, "usb", "removable", "S", now.Add(-ago), true)
		if id == nil {
			t.Fatal("no incident")
		}
		if _, err := testDB.ResolveIncidentBySystem(ctx, tenant.ID, *id, "true_positive"); err != nil {
			t.Fatal(err)
		}
	}
	s, err := testDB.GetSummaryRange(ctx, tenant.ID, time.Now(), store.SummaryRangeWeek)
	if err != nil {
		t.Fatal(err)
	}
	if s.MTTRHours == nil || *s.MTTRHours < 9.9 || *s.MTTRHours > 10.2 {
		t.Errorf("median = %v, want about 10 h (2, 10, 30)", s.MTTRHours)
	}
	if s.IncidentsResolved != 3 {
		t.Errorf("resolved = %d, want 3", s.IncidentsResolved)
	}
	if s.MTTRHoursPrev != nil {
		t.Errorf("previous week mttr = %v, want null", *s.MTTRHoursPrev)
	}
	if len(s.MTTRSeries) != 7 || s.MTTRSeries[6] == nil {
		t.Errorf("series = %v, want today's median set", s.MTTRSeries)
	}
}

func TestTopDestinationsGroupsAndIsolates(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "p1-dest")
	other := newTenant(t, "p1-dest-other")
	device := dataFlowDevice(t, tenant, "p1-dest")
	otherDevice := dataFlowDevice(t, other, "p1-dest-o")
	now := time.Now()

	for i := 0; i < 3; i++ {
		p1Event(t, tenant, device, "usb", "removable", "SanDisk Ultra", now.Add(-time.Hour), false)
	}
	p1Event(t, tenant, device, "cloud_sync", "personal", "Dropbox", now.Add(-time.Hour), false)
	p1Event(t, tenant, device, "file", "internal", "", now.Add(-time.Hour), false)
	p1Event(t, tenant, device, "clipboard", "", "", now.Add(-time.Hour), false)                     // no destination
	p1Event(t, tenant, device, "usb", "removable", "Old", now.Add(-10*24*time.Hour), false)         // outside the week
	p1Event(t, other, otherDevice, "usb", "removable", "SanDisk Ultra", now.Add(-time.Hour), false) // other tenant

	rows, total, err := testDB.TopDestinations(ctx, tenant.ID, now.Add(-7*24*time.Hour), now, 5)
	if err != nil {
		t.Fatal(err)
	}
	if total != 5 {
		t.Errorf("total = %d, want 5 (the clipboard copy went nowhere)", total)
	}
	if len(rows) != 3 || rows[0].Detail != "SanDisk Ultra" || rows[0].Count != 3 {
		t.Fatalf("rows = %+v, want SanDisk Ultra ×3 first of 3", rows)
	}
	for _, r := range rows {
		if r.Kind == "internal" && r.Label != "internal" {
			t.Errorf("no-detail row label = %q, want the kind", r.Label)
		}
	}
}

func TestEnforcementByOSCountsTheEnrolledFleet(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "p1-byos")
	enforceDevice(t, tenant, "w1", "enforce", true)
	enforceDevice(t, tenant, "w2", "monitor", false)
	if _, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "l1", Hostname: "l1", OS: "linux", Mode: "monitor",
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := testDB.EnforcementByOS(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.OSCapabilityRow{}
	for _, r := range rows {
		got[r.OS] = r
	}
	if w := got["windows"]; w.Devices != 2 || w.ShimOK != 1 || w.InEnforce != 1 || w.Monitoring != 1 {
		t.Errorf("windows = %+v", w)
	}
	if l := got["linux"]; l.Devices != 1 || l.Monitoring != 1 {
		t.Errorf("linux = %+v", l)
	}
	if rows, _ := testDB.EnforcementByOS(ctx, newTenant(t, "p1-byos-empty").ID); len(rows) != 0 {
		t.Errorf("an empty tenant sees %d rows", len(rows))
	}
}

func TestPostureInputsAndPendingRequestsSeries(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "p1-inputs")
	c, err := testDB.PostureInputs(ctx, tenant.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c != (store.PostureCounts{}) {
		t.Errorf("empty tenant inputs = %+v, want zero", c)
	}
	series, err := testDB.PendingRequestsSeries(ctx, tenant.ID, time.Now(), 7)
	if err != nil || len(series) != 7 {
		t.Fatalf("series = %v (err %v), want 7 zeros", series, err)
	}
}

func TestPostureSnapshotsAreDailyAppendOnlyAndIsolated(t *testing.T) {
	ctx := context.Background()
	alpha := newTenant(t, "p1-snap-a")
	beta := newTenant(t, "p1-snap-b")
	day := time.Date(2026, time.November, 21, 0, 0, 0, 0, time.UTC)

	snap := store.PostureSnapshot{TenantID: alpha.ID, TakenOn: day, Score: 66,
		Factors: json.RawMessage(`[{"key":"devices","points":10}]`), DevicesProtected: 6, DevicesFleet: 14}
	if taken, err := testDB.PutPostureSnapshot(ctx, snap); err != nil || !taken {
		t.Fatalf("first put: taken %v err %v", taken, err)
	}
	snap.Score = 99
	if taken, err := testDB.PutPostureSnapshot(ctx, snap); err != nil || taken {
		t.Fatalf("second put the same day: taken %v err %v, want a no-op", taken, err)
	}
	got, err := testDB.PostureSnapshotsSince(ctx, alpha.ID, day)
	if err != nil || len(got) != 1 || got[0].Score != 66 || got[0].DevicesFleet != 14 {
		t.Fatalf("alpha snapshots = %+v (err %v), want the first 66 only", got, err)
	}
	if got, _ := testDB.PostureSnapshotsSince(ctx, beta.ID, day); len(got) != 0 {
		t.Errorf("beta reads %d of alpha's snapshots", len(got))
	}

	need, err := testDB.TenantsNeedingPostureSnapshot(ctx, day)
	if err != nil {
		t.Fatal(err)
	}
	var sawAlpha, sawBeta bool
	for _, id := range need {
		sawAlpha = sawAlpha || id == alpha.ID
		sawBeta = sawBeta || id == beta.ID
	}
	if sawAlpha || !sawBeta {
		t.Errorf("needing: alpha %v (want false), beta %v (want true)", sawAlpha, sawBeta)
	}

	// Append-only by grant: the app role cannot rewrite or delete a day.
	conn, err := testDB.AppPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `update posture_snapshots set score = 100`); pgCode(err) != "42501" {
		t.Errorf("update as dlp_app: %v, want insufficient_privilege", err)
	}
	if _, err := conn.Exec(ctx, `delete from posture_snapshots`); pgCode(err) != "42501" {
		t.Errorf("delete as dlp_app: %v, want insufficient_privilege", err)
	}
}
