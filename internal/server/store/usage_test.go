package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// UsageFor -- the Usage & quotas page's one read: per-day buckets, per-channel
// counts, and the window's peaks, off the same events table everything else
// reads. The interesting properties are the ones a chart gets wrong silently:
// a quiet day must still be a row, and the peaks must be per device-hour and
// per minute rather than per window.

func usageEvent(t *testing.T, tenant store.Tenant, device store.Device, channel, verdict string, at time.Time, evidence []byte) {
	t.Helper()
	_, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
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

func TestUsageForFillsEveryDayAndBucketsBlocks(t *testing.T) {
	tenant := newTenant(t, "usage-days")
	device := dataFlowDevice(t, tenant, "usage-days")

	// A fixed clock, mid-day UTC, so the window's day edges are known.
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	since := time.Date(2026, 9, 24, 0, 0, 0, 0, time.UTC) // 7 calendar days

	usageEvent(t, tenant, device, "usb", "log", now.Add(-time.Hour), nil)
	usageEvent(t, tenant, device, "usb", "block", now.Add(-2*time.Hour), nil)
	usageEvent(t, tenant, device, "print", "quarantine", now.AddDate(0, 0, -2), nil)
	// Just before the window: must not appear.
	usageEvent(t, tenant, device, "email", "block", since.Add(-time.Second), nil)

	u, err := testDB.UsageFor(context.Background(), tenant.ID, since, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Days) != 7 {
		t.Fatalf("got %d days, want 7", len(u.Days))
	}
	if u.Days[0].Day != since || u.Days[6].Day != time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC) {
		t.Errorf("window = %s .. %s", u.Days[0].Day, u.Days[6].Day)
	}
	var total, block int64
	for _, d := range u.Days {
		total += d.Total
		block += d.WouldBlock
	}
	if total != 3 || block != 2 {
		t.Errorf("total/would_block = %d/%d, want 3/2", total, block)
	}
	if d := u.Days[4]; d.Total != 1 || d.WouldBlock != 1 {
		t.Errorf("28 Sep = %+v, want the one quarantine", d)
	}
	if d := u.Days[6]; d.Total != 2 || d.WouldBlock != 1 {
		t.Errorf("30 Sep = %+v, want two events, one block", d)
	}
	for _, i := range []int{1, 2, 3, 5} {
		if u.Days[i].Total != 0 {
			t.Errorf("day %d = %+v, want an empty row", i, u.Days[i])
		}
	}

	if len(u.Channels) != 2 || u.Channels[0].Channel != "usb" || u.Channels[0].Events != 2 || u.Channels[1].Channel != "print" {
		t.Errorf("channels = %+v, want usb 2 then print 1", u.Channels)
	}
	if u.OldestEvent == nil || !u.OldestEvent.Equal(since.Add(-time.Second)) {
		t.Errorf("oldest = %v, want the out-of-window event (retention is measured over everything held)", u.OldestEvent)
	}
	// tenants.seat_limit arrived with self-serve sign-up (0053) and defaults
	// to the trial's 25 seats, so a fresh tenant reports that, not nil.
	if u.DevicesLive != 1 || u.SeatLimit == nil || *u.SeatLimit != 25 {
		t.Errorf("devices/seat limit = %d/%v, want 1 and the default seat_limit of 25", u.DevicesLive, u.SeatLimit)
	}
}

func TestUsageForPeaksArePerDeviceHourAndPerMinute(t *testing.T) {
	tenant := newTenant(t, "usage-peaks")
	a := dataFlowDevice(t, tenant, "usage-peaks-a")
	b := dataFlowDevice(t, tenant, "usage-peaks-b")

	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	since := now.AddDate(0, 0, -6)

	// Device a: three events in one minute at 10:00, two more at 10:30; b:
	// one event in the same minute as a's burst. So the busiest minute holds
	// four, the busiest device-hour five.
	for i := range 3 {
		usageEvent(t, tenant, a, "usb", "log", now.Add(-2*time.Hour).Add(time.Duration(i)*time.Second), nil)
	}
	usageEvent(t, tenant, a, "usb", "log", now.Add(-90*time.Minute), nil)
	usageEvent(t, tenant, a, "usb", "log", now.Add(-89*time.Minute), []byte("0123456789"))
	usageEvent(t, tenant, b, "usb", "log", now.Add(-2*time.Hour).Add(5*time.Second), []byte("abc"))

	u, err := testDB.UsageFor(context.Background(), tenant.ID, since, now)
	if err != nil {
		t.Fatal(err)
	}
	if u.PeakMinute != 4 {
		t.Errorf("peak minute = %d, want 4", u.PeakMinute)
	}
	if u.PeakDeviceHour != 5 {
		t.Errorf("peak device-hour = %d, want 5", u.PeakDeviceHour)
	}
	if u.PeakEvidenceBytes != 10 {
		t.Errorf("peak evidence = %d bytes, want 10", u.PeakEvidenceBytes)
	}
	if u.DevicesLive != 2 {
		t.Errorf("devices = %d, want 2", u.DevicesLive)
	}
}

func TestUsageForIsScopedToTheTenant(t *testing.T) {
	alpha := newTenant(t, "usage-iso-a")
	beta := newTenant(t, "usage-iso-b")
	da := dataFlowDevice(t, alpha, "usage-iso-a")
	db := dataFlowDevice(t, beta, "usage-iso-b")

	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	since := now.AddDate(0, 0, -6)
	usageEvent(t, alpha, da, "usb", "block", now.Add(-time.Hour), nil)
	for range 3 {
		usageEvent(t, beta, db, "clipboard", "log", now.Add(-time.Hour), []byte("beta-only"))
	}

	u, err := testDB.UsageFor(context.Background(), alpha.ID, since, now)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, d := range u.Days {
		total += d.Total
	}
	if total != 1 || u.PeakMinute != 1 || u.PeakEvidenceBytes != 0 || u.DevicesLive != 1 {
		t.Errorf("alpha sees beta's rows: total %d, peak minute %d, evidence %d, devices %d",
			total, u.PeakMinute, u.PeakEvidenceBytes, u.DevicesLive)
	}
	if len(u.Channels) != 1 || u.Channels[0].Channel != "usb" {
		t.Errorf("alpha channels = %+v, want usb only", u.Channels)
	}
}
