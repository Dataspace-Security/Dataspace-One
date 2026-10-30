package notify

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The fan-out against a real database: who gets a feed row, who gets an
// email and when, and what a route receives. The pure window and schedule
// maths is in notify_test.go.

type stubMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct{ To, Subject, Body string }

func (m *stubMailer) Send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to, subject, body})
	return nil
}

func (m *stubMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

func (m *stubMailer) last() sentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sent[len(m.sent)-1]
}

type harness struct {
	env    *storetest.Env
	tenant store.Tenant
	mail   *stubMailer
	clock  time.Time
	svc    *Service
}

func newHarness(t *testing.T, label string) *harness {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, label)
	h := &harness{env: env, tenant: env.NewTenant(t, "alpha-"+label), mail: &stubMailer{}}
	h.clock = time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	// SyncDelivery: these tests read the mailbox and the route's receiver
	// the moment Emit returns. The off-path delivery a server gets is
	// covered by TestEmitDeliversOffTheCallersPath.
	h.svc = New(env.DB, Options{
		Mailer: h.mail, Reach: siem.ReachPrivate, BaseURL: "https://dlp.alpha.example",
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return h.clock },
		SyncDelivery: true,
	})
	return h
}

// route adds an enabled route for the tenant pointed at srv, listening for
// the given kinds.
func (h *harness) route(t *testing.T, kind, destination string, kinds ...Kind) store.NotificationRoute {
	t.Helper()
	events := make([]string, 0, len(kinds))
	for _, k := range kinds {
		events = append(events, string(k))
	}
	r, err := h.env.DB.CreateNotificationRoute(context.Background(), store.NotificationRoute{
		TenantID: h.tenant.ID, Kind: kind, Destination: destination, Events: events, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create route: %v", err)
	}
	return r
}

// counter is an HTTP receiver that counts what it was sent.
type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (c *counter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// eventually polls cond for up to two seconds, for the asynchronous path.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: not within two seconds", what)
}

func (h *harness) user(t *testing.T, email, role string) store.User {
	t.Helper()
	u, err := h.env.DB.CreateUser(context.Background(), store.User{TenantID: h.tenant.ID, Email: email, Role: role})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func (h *harness) feed(t *testing.T, userID uuid.UUID) ([]store.Notification, int) {
	t.Helper()
	rows, unread, err := h.env.DB.ListNotifications(context.Background(), h.tenant.ID, userID, false, 50)
	if err != nil {
		t.Fatalf("list notifications: %v", err)
	}
	return rows, unread
}

func TestEmitWritesAFeedRowPerPersonAndEmailsInstantly(t *testing.T) {
	h := newHarness(t, "notifyemit")
	ctx := context.Background()
	a := h.user(t, "a@alpha.example", "admin")
	b := h.user(t, "b@alpha.example", "analyst")

	h.svc.Emit(ctx, h.tenant.ID, IncidentCritical, Payload{
		Title: "Critical incident opened", Body: "priya on the usb channel", Link: "/incidents",
	})

	for _, u := range []store.User{a, b} {
		rows, unread := h.feed(t, u.ID)
		if len(rows) != 1 || unread != 1 {
			t.Fatalf("%s: feed = %d rows, %d unread; want 1 and 1", u.Email, len(rows), unread)
		}
		if rows[0].EmailedAt == nil || rows[0].EmailTiming != TimingInstant {
			t.Errorf("%s: row not marked emailed instantly: %+v", u.Email, rows[0])
		}
	}
	if h.mail.count() != 2 {
		t.Fatalf("sent %d emails, want 2", h.mail.count())
	}
	m := h.mail.last()
	if !strings.Contains(m.Subject, "Critical incident opened") || !strings.Contains(m.Body, "https://dlp.alpha.example/incidents") {
		t.Errorf("email = %+v", m)
	}
}

func TestEmitDeliversOffTheCallersPath(t *testing.T) {
	h := newHarness(t, "notifyasync")
	ctx := context.Background()
	a := h.user(t, "a@alpha.example", "admin")
	rx := &counter{}
	srv := httptest.NewServer(rx)
	defer srv.Close()
	h.route(t, RouteSlack, srv.URL, IncidentCritical)

	// A server's service: delivery is not on the caller's path.
	svc := New(h.env.DB, Options{
		Mailer: h.mail, Reach: siem.ReachPrivate, BaseURL: "https://dlp.alpha.example",
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return h.clock },
	})

	// A context that is already cancelled, as a handler's is the moment it
	// returns: the feed row and the deliveries must not be lost to it.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	svc.Emit(cancelled, h.tenant.ID, IncidentCritical, Payload{Title: "Critical incident opened", Link: "/incidents"})

	// The feed row is there when Emit returns.
	if rows, _ := h.feed(t, a.ID); len(rows) != 1 {
		t.Fatalf("feed = %d rows the moment Emit returned, want 1", len(rows))
	}
	// The email and the route follow.
	eventually(t, "instant email", func() bool { return h.mail.count() == 1 })
	eventually(t, "route delivery", func() bool { return rx.count() == 1 })
	eventually(t, "row marked emailed", func() bool {
		rows, _ := h.feed(t, a.ID)
		return len(rows) == 1 && rows[0].EmailedAt != nil
	})
}

func TestEmitToANamedRecipientReachesOnlyThem(t *testing.T) {
	h := newHarness(t, "notifyrecipient")
	ctx := context.Background()
	a := h.user(t, "a@alpha.example", "admin")
	b := h.user(t, "b@alpha.example", "analyst")

	h.svc.Emit(ctx, h.tenant.ID, IncidentAssigned, Payload{Title: "Incident assigned to you", Recipient: &b.ID})

	if rows, _ := h.feed(t, a.ID); len(rows) != 0 {
		t.Fatalf("the admin got %d rows for an incident assigned to someone else", len(rows))
	}
	if rows, _ := h.feed(t, b.ID); len(rows) != 1 {
		t.Fatalf("the assignee got %d rows, want 1", len(rows))
	}
	if h.mail.count() != 1 || h.mail.last().To != b.Email {
		t.Fatalf("mail = %d sent, last to %q", h.mail.count(), h.mail.last().To)
	}
}

func TestQuietHoursDelayAHighButNotACritical(t *testing.T) {
	h := newHarness(t, "notifyquiet")
	ctx := context.Background()
	u := h.user(t, "night@alpha.example", "analyst")

	kolkata, _ := time.LoadLocation("Asia/Kolkata")
	if err := h.env.DB.SetQuietHours(ctx, h.tenant.ID, u.ID, store.QuietHours{
		Enabled: true, FromMinute: 22 * 60, ToMinute: 7*60 + 30, Timezone: "Asia/Kolkata", CriticalOverride: true,
	}); err != nil {
		t.Fatal(err)
	}
	// High is off by default; this person asked for it, instantly.
	if err := h.env.DB.SetNotificationPreferences(ctx, h.tenant.ID, u.ID, []store.NotificationPreference{
		{UserID: u.ID, Kind: string(IncidentHigh), Email: true, Timing: TimingInstant},
	}); err != nil {
		t.Fatal(err)
	}

	h.clock = time.Date(2026, 10, 1, 23, 0, 0, 0, kolkata) // inside the window
	h.svc.Emit(ctx, h.tenant.ID, IncidentHigh, Payload{Title: "High incident opened"})
	if h.mail.count() != 0 {
		t.Fatalf("a high incident at 23:00 inside quiet hours sent %d email(s)", h.mail.count())
	}
	rows, _ := h.feed(t, u.ID)
	if len(rows) != 1 {
		t.Fatalf("feed rows = %d, want 1 (the feed is never quiet)", len(rows))
	}
	wantAfter := time.Date(2026, 10, 2, 7, 30, 0, 0, kolkata)
	if !rows[0].EmailAfter.Equal(wantAfter) || rows[0].EmailedAt != nil {
		t.Fatalf("delayed row = after %s emailed %v; want after %s, not emailed", rows[0].EmailAfter, rows[0].EmailedAt, wantAfter)
	}

	h.svc.Emit(ctx, h.tenant.ID, IncidentCritical, Payload{Title: "Critical incident opened"})
	if h.mail.count() != 1 || !strings.Contains(h.mail.last().Subject, "Critical") {
		t.Fatalf("a critical incident with the override on should wake them: %d sent", h.mail.count())
	}

	// Morning: the held notice goes.
	h.clock = time.Date(2026, 10, 2, 8, 0, 0, 0, kolkata)
	if err := h.svc.DeliverPending(ctx); err != nil {
		t.Fatal(err)
	}
	if h.mail.count() != 2 || !strings.Contains(h.mail.last().Subject, "High incident opened") {
		t.Fatalf("after the window: %d sent, last %q", h.mail.count(), h.mail.last().Subject)
	}
}

func TestQuietHoursWithoutTheOverrideHoldCriticalToo(t *testing.T) {
	h := newHarness(t, "notifyquietall")
	ctx := context.Background()
	u := h.user(t, "night@alpha.example", "analyst")
	kolkata, _ := time.LoadLocation("Asia/Kolkata")
	if err := h.env.DB.SetQuietHours(ctx, h.tenant.ID, u.ID, store.QuietHours{
		Enabled: true, FromMinute: 22 * 60, ToMinute: 7 * 60, Timezone: "Asia/Kolkata", CriticalOverride: false,
	}); err != nil {
		t.Fatal(err)
	}
	h.clock = time.Date(2026, 10, 1, 23, 0, 0, 0, kolkata)
	h.svc.Emit(ctx, h.tenant.ID, IncidentCritical, Payload{Title: "Critical incident opened"})
	if h.mail.count() != 0 {
		t.Fatalf("override off: critical should wait, but %d sent", h.mail.count())
	}
}

func TestHourlyDigestBatchesAndWaitsItsHour(t *testing.T) {
	h := newHarness(t, "notifydigest")
	ctx := context.Background()
	u := h.user(t, "digest@alpha.example", "analyst")
	if err := h.env.DB.SetNotificationPreferences(ctx, h.tenant.ID, u.ID, []store.NotificationPreference{
		{UserID: u.ID, Kind: string(IncidentHigh), Email: true, Timing: TimingHourly},
	}); err != nil {
		t.Fatal(err)
	}

	h.svc.Emit(ctx, h.tenant.ID, IncidentHigh, Payload{Title: "High incident opened", Body: "first"})
	h.clock = h.clock.Add(10 * time.Minute)
	h.svc.Emit(ctx, h.tenant.ID, IncidentHigh, Payload{Title: "High incident opened", Body: "second"})
	if h.mail.count() != 0 {
		t.Fatalf("hourly rows emailed instantly: %d", h.mail.count())
	}

	h.clock = h.clock.Add(20 * time.Minute) // 30 minutes after the first
	if err := h.svc.DeliverPending(ctx); err != nil {
		t.Fatal(err)
	}
	if h.mail.count() != 0 {
		t.Fatalf("digest sent before the hour was up: %d", h.mail.count())
	}

	h.clock = h.clock.Add(31 * time.Minute) // 61 minutes after the first
	if err := h.svc.DeliverPending(ctx); err != nil {
		t.Fatal(err)
	}
	if h.mail.count() != 1 {
		t.Fatalf("digest emails = %d, want exactly 1 covering both rows", h.mail.count())
	}
	m := h.mail.last()
	if !strings.Contains(m.Subject, "2 notifications") || !strings.Contains(m.Body, "first") || !strings.Contains(m.Body, "second") {
		t.Errorf("digest = %+v", m)
	}
	rows, _ := h.feed(t, u.ID)
	for _, r := range rows {
		if r.EmailedAt == nil {
			t.Errorf("row %s not marked emailed after the digest", r.ID)
		}
	}
	// Nothing left to send.
	if err := h.svc.DeliverPending(ctx); err != nil || h.mail.count() != 1 {
		t.Fatalf("a second pass re-sent: %d, err %v", h.mail.count(), err)
	}
}

func TestASavedOffPreferenceSkipsFeedAndEmail(t *testing.T) {
	h := newHarness(t, "notifyoff")
	ctx := context.Background()
	u := h.user(t, "quiet@alpha.example", "analyst")
	if err := h.env.DB.SetNotificationPreferences(ctx, h.tenant.ID, u.ID, []store.NotificationPreference{
		{UserID: u.ID, Kind: string(ApprovalRequested), Email: false, Timing: TimingInstant},
	}); err != nil {
		t.Fatal(err)
	}
	h.svc.Emit(ctx, h.tenant.ID, ApprovalRequested, Payload{Title: "Approval requested"})
	if rows, _ := h.feed(t, u.ID); len(rows) != 0 || h.mail.count() != 0 {
		t.Fatalf("switched off, yet %d rows and %d emails", len(rows), h.mail.count())
	}

	// Default-off (high) still reaches the feed, just not email.
	h.svc.Emit(ctx, h.tenant.ID, IncidentHigh, Payload{Title: "High incident opened"})
	rows, _ := h.feed(t, u.ID)
	if len(rows) != 1 || rows[0].EmailTiming != "none" || h.mail.count() != 0 {
		t.Fatalf("default-off high: rows=%d timing=%q mails=%d", len(rows), rows[0].EmailTiming, h.mail.count())
	}
}

func TestWeeklySummaryIsEmittedOncePerWeek(t *testing.T) {
	h := newHarness(t, "notifyweekly")
	ctx := context.Background()
	u := h.user(t, "weekly@alpha.example", "admin")

	// Thursday: this week's Monday 08:00 has passed and nothing was sent.
	h.clock = time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	if err := h.svc.WeeklySummaries(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ := h.feed(t, u.ID)
	if len(rows) != 1 || rows[0].Kind != string(WeeklySummary) {
		t.Fatalf("weekly rows = %d (%+v)", len(rows), rows)
	}
	if !strings.Contains(rows[0].Body, "incidents opened") {
		t.Errorf("summary body = %q", rows[0].Body)
	}

	// Friday: not again.
	h.clock = h.clock.Add(24 * time.Hour)
	if err := h.svc.WeeklySummaries(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, _ := h.feed(t, u.ID); len(rows) != 1 {
		t.Fatalf("weekly summary repeated within the week: %d rows", len(rows))
	}

	// Next Monday 08:05 UTC (the tenant default timezone): once more.
	h.clock = time.Date(2026, 10, 5, 8, 5, 0, 0, time.UTC)
	if err := h.svc.WeeklySummaries(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, _ := h.feed(t, u.ID); len(rows) != 2 {
		t.Fatalf("next week's summary missing: %d rows", len(rows))
	}
}

func TestWeeklySummaryReachesARouteOncePerWeekWithNoRecipients(t *testing.T) {
	h := newHarness(t, "notifyweeklyroute")
	ctx := context.Background()
	// No members at all: nothing will ever be written to the feed, so a
	// once-per-week rule keyed off feed rows would re-send every tick.
	rx := &counter{}
	srv := httptest.NewServer(rx)
	defer srv.Close()
	h.route(t, RouteSlack, srv.URL, WeeklySummary)

	// Thursday: due, and never sent.
	h.clock = time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := h.svc.WeeklySummaries(ctx); err != nil {
			t.Fatal(err)
		}
		if rx.count() != 1 {
			t.Fatalf("after tick %d the route had %d summaries, want 1", i+1, rx.count())
		}
	}
	tenants, err := h.env.DB.TenantsForWeeklySummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 1 || tenants[0].SummarySentAt == nil || !tenants[0].SummarySentAt.Equal(h.clock) {
		t.Fatalf("weekly_summary_sent_at = %+v, want %v", tenants, h.clock)
	}

	// Friday: still this week.
	h.clock = h.clock.Add(24 * time.Hour)
	if err := h.svc.WeeklySummaries(ctx); err != nil {
		t.Fatal(err)
	}
	if rx.count() != 1 {
		t.Fatalf("route got %d summaries within one week", rx.count())
	}

	// Next Monday 08:05: once more.
	h.clock = time.Date(2026, 10, 5, 8, 5, 0, 0, time.UTC)
	if err := h.svc.WeeklySummaries(ctx); err != nil {
		t.Fatal(err)
	}
	if rx.count() != 2 {
		t.Fatalf("route got %d summaries after a new week began, want 2", rx.count())
	}

	// A deleted workspace gets no summary.
	conn := h.env.AdminConn(t)
	if _, err := conn.Exec(ctx, `update tenants set deleted_at = now() where id = $1`, h.tenant.ID); err != nil {
		t.Fatal(err)
	}
	h.clock = time.Date(2026, 10, 12, 8, 5, 0, 0, time.UTC)
	if err := h.svc.WeeklySummaries(ctx); err != nil {
		t.Fatal(err)
	}
	if rx.count() != 2 {
		t.Fatalf("a deleted workspace was sent a summary (%d deliveries)", rx.count())
	}
	if tenants, _ := h.env.DB.TenantsForWeeklySummary(ctx); len(tenants) != 0 {
		t.Errorf("a deleted tenant is still listed for the weekly summary: %+v", tenants)
	}
}

func TestSlackRouteReceivesTextAndHealthIsRecorded(t *testing.T) {
	h := newHarness(t, "notifyroute")
	ctx := context.Background()
	h.user(t, "a@alpha.example", "admin")

	got := make(chan map[string]any, 4)
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		got <- payload
		w.WriteHeader(status)
	}))
	defer srv.Close()

	route, err := h.env.DB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: h.tenant.ID, Kind: RouteSlack, Destination: srv.URL,
		Events: []string{string(IncidentCritical)}, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// A kind the route does not listen for: nothing.
	h.svc.Emit(ctx, h.tenant.ID, IncidentHigh, Payload{Title: "High incident opened"})
	select {
	case p := <-got:
		t.Fatalf("route received an event it does not listen for: %v", p)
	case <-time.After(100 * time.Millisecond):
	}

	h.svc.Emit(ctx, h.tenant.ID, IncidentCritical, Payload{Title: "Critical incident opened", Body: "priya on usb", Link: "/incidents"})
	select {
	case p := <-got:
		text, _ := p["text"].(string)
		if !strings.Contains(text, "Critical incident opened") || !strings.Contains(text, "https://dlp.alpha.example/incidents") {
			t.Errorf("slack text = %q", text)
		}
		if len(p) != 1 {
			t.Errorf("slack payload should be exactly {text}: %v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("route never received the critical event")
	}
	after, _ := h.env.DB.GetNotificationRoute(ctx, h.tenant.ID, route.ID)
	if after.Failing || after.LastDeliveryAt == nil {
		t.Fatalf("health after success = %+v", after)
	}

	status = http.StatusInternalServerError
	h.svc.Emit(ctx, h.tenant.ID, IncidentCritical, Payload{Title: "Critical incident opened"})
	<-got
	after, _ = h.env.DB.GetNotificationRoute(ctx, h.tenant.ID, route.ID)
	if !after.Failing || !strings.Contains(after.LastError, "500") {
		t.Fatalf("health after a 500 = %+v", after)
	}
}

func TestEmailRouteSendsToEveryAddress(t *testing.T) {
	h := newHarness(t, "notifyemailroute")
	ctx := context.Background()
	if _, err := h.env.DB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: h.tenant.ID, Kind: RouteEmail, Destination: "dpo@alpha.example, soc@alpha.example",
		Events: []string{string(EnforcementDisabled)}, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	// No console users at all: the route still fires.
	h.svc.Emit(ctx, h.tenant.ID, EnforcementDisabled, Payload{Title: "Enforcement turned off"})
	if h.mail.count() != 2 {
		t.Fatalf("email route sent %d, want one per address", h.mail.count())
	}
}

func TestAPausedRouteIsSkipped(t *testing.T) {
	h := newHarness(t, "notifypaused")
	ctx := context.Background()
	route, err := h.env.DB.CreateNotificationRoute(ctx, store.NotificationRoute{
		TenantID: h.tenant.ID, Kind: RouteEmail, Destination: "dpo@alpha.example",
		Events: []string{string(EnforcementDisabled)}, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.SetNotificationRouteEnabled(ctx, h.tenant.ID, route.ID, false); err != nil {
		t.Fatal(err)
	}
	h.svc.Emit(ctx, h.tenant.ID, EnforcementDisabled, Payload{Title: "Enforcement turned off"})
	if h.mail.count() != 0 {
		t.Fatalf("paused route delivered %d", h.mail.count())
	}
}

func TestNilServiceIsSafe(t *testing.T) {
	var s *Service
	s.Emit(context.Background(), uuid.New(), IncidentCritical, Payload{})
	if err := s.DeliverPending(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.WeeklySummaries(context.Background()); err != nil {
		t.Fatal(err)
	}
}
