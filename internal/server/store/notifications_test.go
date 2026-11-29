package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The notification tables' own round trips. The fan-out that writes them
// is proven in internal/server/notify/service_test.go; this file is the
// thinner proof that each store method does what its name says.

func notificationUser(t *testing.T, tenant store.Tenant, email string) store.User {
	t.Helper()
	u, err := testDB.CreateUser(context.Background(), store.User{TenantID: tenant.ID, Email: email, Role: "analyst"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func TestNotificationPreferencesUpsertPerKind(t *testing.T) {
	tenant := newTenant(t, "alpha")
	u := notificationUser(t, tenant, "prefs@alpha.example")
	ctx := context.Background()

	if got, err := testDB.NotificationPreferences(ctx, tenant.ID, u.ID); err != nil || len(got) != 0 {
		t.Fatalf("fresh user has %d preferences (%v), want none stored", len(got), err)
	}
	if err := testDB.SetNotificationPreferences(ctx, tenant.ID, u.ID, []store.NotificationPreference{
		{UserID: u.ID, Kind: "incident.high", Email: true, Timing: "hourly"},
		{UserID: u.ID, Kind: "weekly.summary", Email: false, Timing: "daily"},
	}); err != nil {
		t.Fatalf("set: %v", err)
	}
	// Changing one row leaves the other.
	if err := testDB.SetNotificationPreferences(ctx, tenant.ID, u.ID, []store.NotificationPreference{
		{UserID: u.ID, Kind: "incident.high", Email: true, Timing: "instant"},
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err := testDB.NotificationPreferences(ctx, tenant.ID, u.ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("after update: %d rows, %v", len(got), err)
	}
	if got[0].Kind != "incident.high" || got[0].Timing != "instant" || got[1].Kind != "weekly.summary" || got[1].Email {
		t.Fatalf("rows = %+v", got)
	}

	// The check constraint refuses an unknown kind.
	err = testDB.SetNotificationPreferences(ctx, tenant.ID, u.ID, []store.NotificationPreference{
		{UserID: u.ID, Kind: "incident.unknown", Email: true, Timing: "instant"},
	})
	if err == nil {
		t.Fatal("an unknown kind was stored")
	}
}

func TestQuietHoursAbsentUntilSet(t *testing.T) {
	tenant := newTenant(t, "alpha")
	u := notificationUser(t, tenant, "quiet@alpha.example")
	ctx := context.Background()

	if _, found, err := testDB.QuietHoursFor(ctx, tenant.ID, u.ID); err != nil || found {
		t.Fatalf("fresh user: found=%v err=%v", found, err)
	}
	want := store.QuietHours{Enabled: true, FromMinute: 1320, ToMinute: 450, Timezone: "Asia/Kolkata", CriticalOverride: false}
	if err := testDB.SetQuietHours(ctx, tenant.ID, u.ID, want); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, found, err := testDB.QuietHoursFor(ctx, tenant.ID, u.ID)
	if err != nil || !found || got != want {
		t.Fatalf("got %+v found=%v err=%v, want %+v", got, found, err, want)
	}
	if err := testDB.SetQuietHours(ctx, tenant.ID, u.ID, store.QuietHours{Timezone: "Mars/Olympus"}); err == nil {
		t.Fatal("an unknown timezone was stored")
	}
	if err := testDB.SetQuietHours(ctx, tenant.ID, u.ID, store.QuietHours{FromMinute: 1500, Timezone: "UTC"}); err == nil {
		t.Fatal("a minute past midnight was stored")
	}
}

func TestNotificationFeedListsNewestFirstAndMarksRead(t *testing.T) {
	tenant := newTenant(t, "alpha")
	u := notificationUser(t, tenant, "feed@alpha.example")
	other := notificationUser(t, tenant, "other@alpha.example")
	ctx := context.Background()
	base := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)

	rows := []store.Notification{
		{UserID: u.ID, Kind: "incident.high", Title: "first", CreatedAt: base},
		{UserID: u.ID, Kind: "incident.high", Title: "second", CreatedAt: base.Add(time.Minute)},
		{UserID: other.ID, Kind: "incident.high", Title: "someone else's", CreatedAt: base},
	}
	if err := testDB.InsertNotifications(ctx, tenant.ID, rows); err != nil {
		t.Fatalf("insert: %v", err)
	}
	got, unread, err := testDB.ListNotifications(ctx, tenant.ID, u.ID, true, 10)
	if err != nil || len(got) != 2 || unread != 2 {
		t.Fatalf("list: %d rows, %d unread, %v", len(got), unread, err)
	}
	if got[0].Title != "second" {
		t.Fatalf("newest first expected, got %q", got[0].Title)
	}

	// Another person's id affects nothing.
	n, err := testDB.MarkNotificationsRead(ctx, tenant.ID, u.ID, []uuid.UUID{rows[2].ID}, false, base)
	if err != nil || len(n) != 0 {
		t.Fatalf("marking someone else's row: n=%v err=%v", n, err)
	}
	n, err = testDB.MarkNotificationsRead(ctx, tenant.ID, u.ID, []uuid.UUID{rows[0].ID}, false, base)
	if err != nil || len(n) != 1 || n[0] != rows[0].ID {
		t.Fatalf("mark one: n=%v err=%v", n, err)
	}
	if _, unread, _ := testDB.ListNotifications(ctx, tenant.ID, u.ID, true, 10); unread != 1 {
		t.Fatalf("unread after marking one = %d", unread)
	}
	n, err = testDB.MarkNotificationsRead(ctx, tenant.ID, u.ID, nil, true, base)
	if err != nil || len(n) != 1 || n[0] != rows[1].ID {
		t.Fatalf("mark all: n=%v err=%v", n, err)
	}
	all, unread, _ := testDB.ListNotifications(ctx, tenant.ID, u.ID, false, 10)
	if unread != 0 || len(all) != 2 {
		t.Fatalf("after mark all: %d rows, %d unread", len(all), unread)
	}

	// Undoing "Mark all read" with the ids it returned; someone else's id
	// is untouched.
	if k, err := testDB.MarkNotificationsUnread(ctx, tenant.ID, u.ID, append(n, rows[2].ID)); err != nil || k != 1 {
		t.Fatalf("mark unread: %d, %v", k, err)
	}
	if _, unread, _ := testDB.ListNotifications(ctx, tenant.ID, u.ID, true, 10); unread != 1 {
		t.Fatalf("unread after undo = %d, want 1", unread)
	}
}

func TestPendingNotificationEmailsAcrossTenants(t *testing.T) {
	a := newTenant(t, "alpha")
	b := newTenant(t, "beta")
	ua := notificationUser(t, a, "a@alpha.example")
	ub := notificationUser(t, b, "b@beta.example")
	ctx := context.Background()
	now := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		tenant store.Tenant
		user   store.User
		timing string
		after  time.Time
	}{
		{a, ua, "instant", now},
		{a, ua, "none", now},                   // feed-only, never emailed
		{a, ua, "instant", now.Add(time.Hour)}, // held by quiet hours
		{b, ub, "daily", now},
	} {
		if err := testDB.InsertNotifications(ctx, tc.tenant.ID, []store.Notification{
			{UserID: tc.user.ID, Kind: "incident.high", Title: "x", CreatedAt: now, EmailTiming: tc.timing, EmailAfter: tc.after},
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The query is system-wide and this package's test database is shared
	// across its tests, so look only at this test's own two tenants.
	ours := func(rows []store.PendingNotificationEmail) []store.PendingNotificationEmail {
		var out []store.PendingNotificationEmail
		for _, r := range rows {
			if r.TenantID == a.ID || r.TenantID == b.ID {
				out = append(out, r)
			}
		}
		return out
	}
	all, err := testDB.PendingNotificationEmails(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	pending := ours(all)
	if len(pending) != 2 {
		t.Fatalf("pending = %d rows, want 2 (one per tenant): %+v", len(pending), pending)
	}
	seen := map[string]bool{}
	for _, p := range pending {
		seen[p.UserEmail] = true
	}
	if !seen["a@alpha.example"] || !seen["b@beta.example"] {
		t.Fatalf("pending addresses = %v", seen)
	}
	if err := testDB.MarkNotificationsEmailed(ctx, a.ID, []uuid.UUID{pending[0].ID, pending[1].ID}, now); err != nil {
		t.Fatal(err)
	}
	// Tenant-scoped: only tenant A's row was marked.
	all, _ = testDB.PendingNotificationEmails(ctx, now)
	pending = ours(all)
	if len(pending) != 1 || pending[0].TenantID != b.ID {
		t.Fatalf("after marking under tenant A: %+v", pending)
	}
}

func TestNotificationRoutesLifecycle(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	r, err := testDB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: tenant.ID, Kind: "slack", Destination: "https://hooks.slack.example/x",
		Events: []string{"incident.critical"}, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	list, err := testDB.ListNotificationRoutes(ctx, tenant.ID)
	if err != nil || len(list) != 1 || list[0].ID != r.ID || len(list[0].Events) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := testDB.RecordNotificationRouteFailure(ctx, tenant.ID, r.ID, "500", now); err != nil {
		t.Fatal(err)
	}
	got, _ := testDB.GetNotificationRoute(ctx, tenant.ID, r.ID)
	if !got.Failing || got.LastError != "500" {
		t.Fatalf("after failure: %+v", got)
	}
	if err := testDB.RecordNotificationRouteSuccess(ctx, tenant.ID, r.ID, now); err != nil {
		t.Fatal(err)
	}
	got, _ = testDB.GetNotificationRoute(ctx, tenant.ID, r.ID)
	if got.Failing || got.LastDeliveryAt == nil || got.LastError != "" {
		t.Fatalf("after success: %+v", got)
	}
	if err := testDB.SetNotificationRouteEnabled(ctx, tenant.ID, r.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ = testDB.GetNotificationRoute(ctx, tenant.ID, r.ID); got.Enabled {
		t.Fatal("still enabled after pause")
	}
	if err := testDB.DeleteNotificationRoute(ctx, tenant.ID, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := testDB.DeleteNotificationRoute(ctx, tenant.ID, r.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("second delete = %v, want ErrNoRows", err)
	}
	if err := testDB.SetNotificationRouteEnabled(ctx, tenant.ID, uuid.New(), true); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("enabling a missing route = %v, want ErrNoRows", err)
	}
	if err := testDB.SetNotificationRouteEnabled(ctx, tenant.ID, r.ID, true); err == nil || !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("enabling a deleted route = %v", err)
	}
	if _, err := testDB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: tenant.ID, Kind: "fax", Destination: "x", Enabled: true,
	}, nil); err == nil {
		t.Fatal("an unknown route kind was stored")
	}
}

func TestNotificationRecipientsCarrySavedSettings(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()
	plain := notificationUser(t, tenant, "plain@alpha.example")
	tuned := notificationUser(t, tenant, "tuned@alpha.example")

	if err := testDB.SetNotificationPreferences(ctx, tenant.ID, tuned.ID, []store.NotificationPreference{
		{UserID: tuned.ID, Kind: "incident.high", Email: true, Timing: "daily"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := testDB.SetQuietHours(ctx, tenant.ID, tuned.ID, store.QuietHours{Enabled: true, FromMinute: 1, ToMinute: 2, Timezone: "UTC", CriticalOverride: true}); err != nil {
		t.Fatal(err)
	}
	rs, err := testDB.NotificationRecipients(ctx, tenant.ID, "incident.high")
	if err != nil || len(rs) != 2 {
		t.Fatalf("recipients = %d, %v", len(rs), err)
	}
	byID := map[uuid.UUID]store.NotificationRecipient{}
	for _, r := range rs {
		byID[r.UserID] = r
	}
	if p := byID[plain.ID]; p.HasPreference || p.HasQuietHours {
		t.Fatalf("plain user reports settings it never saved: %+v", p)
	}
	if tn := byID[tuned.ID]; !tn.HasPreference || tn.Preference.Timing != "daily" || !tn.HasQuietHours || tn.QuietHours.FromMinute != 1 {
		t.Fatalf("tuned user = %+v", tn)
	}
	// A different kind: the preference is absent, quiet hours still present.
	rs, _ = testDB.NotificationRecipients(ctx, tenant.ID, "incident.critical")
	for _, r := range rs {
		if r.UserID == tuned.ID && (r.HasPreference || !r.HasQuietHours) {
			t.Fatalf("critical for tuned user = %+v", r)
		}
	}
}
