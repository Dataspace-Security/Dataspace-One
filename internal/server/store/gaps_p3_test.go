package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// GA10: a request is stamped with the tenant's expiry window when it is
// filed, the sweep closes it once that passes, and the window is per tenant.
func TestRequestsExpireOnTheirTenantsWindow(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	devA, devB := enrollTestDevice(t, a, "EXP-A"), enrollTestDevice(t, b, "EXP-B")
	adminA := testApprover(t, a)

	if s, err := testDB.ApprovalSettingsFor(ctx, a.ID); err != nil || s.ExpiryHours != 48 || len(s.DeciderRoles) != 3 {
		t.Fatalf("defaults = %+v, %v", s, err)
	}
	if err := testDB.SetApprovalSettings(ctx, a.ID, store.ApprovalSettings{ExpiryHours: 2, DeciderRoles: []string{"owner", "admin"}}, adminA, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Tenant B keeps the defaults: settings are per tenant.
	if s, _ := testDB.ApprovalSettingsFor(ctx, b.ID); s.ExpiryHours != 48 {
		t.Errorf("tenant B sees %d hours", s.ExpiryHours)
	}
	// The database refuses a role that cannot decide.
	if err := testDB.SetApprovalSettings(ctx, a.ID, store.ApprovalSettings{ExpiryHours: 2, DeciderRoles: []string{"auditor"}}, adminA, time.Now()); err == nil {
		t.Error("auditor stored as a decider")
	}

	reqA := fileTestException(t, a, devA.ID, "asha", "1d")
	reqB := fileTestException(t, b, devB.ID, "bilal", "1d")
	gotA, _ := testDB.GetApprovalRequest(ctx, a.ID, reqA.ID)
	gotB, _ := testDB.GetApprovalRequest(ctx, b.ID, reqB.ID)
	if gotA.ExpiresAt == nil || gotA.ExpiresAt.Sub(gotA.RequestedAt).Round(time.Minute) != 2*time.Hour {
		t.Fatalf("A expires_at = %v (asked %v)", gotA.ExpiresAt, gotA.RequestedAt)
	}
	if gotB.ExpiresAt == nil || gotB.ExpiresAt.Sub(gotB.RequestedAt).Round(time.Minute) != 48*time.Hour {
		t.Fatalf("B expires_at = %v", gotB.ExpiresAt)
	}

	// Three hours on: A's request is past its window, B's is not.
	expired, err := testDB.ExpireDueApprovals(ctx, time.Now().Add(3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	mine := 0
	for _, e := range expired {
		if e.ID == reqB.ID {
			t.Error("tenant B's request expired on tenant A's window")
		}
		if e.ID == reqA.ID {
			mine++
		}
	}
	if mine != 1 {
		t.Fatalf("A's request expired %d times", mine)
	}
	gotA, _ = testDB.GetApprovalRequest(ctx, a.ID, reqA.ID)
	if gotA.Status != store.ApprovalExpired || gotA.DecidedAt == nil || gotA.DecidedBy != nil {
		t.Errorf("after expiry = %+v", gotA)
	}
	// It is no longer decidable, and it is in the decided history.
	if _, _, err := testDB.ApproveException(ctx, a.ID, store.ApproveExceptionInput{ApprovalID: reqA.ID, DecidedBy: adminA}, time.Now()); !errors.Is(err, store.ErrApprovalNotFound) {
		t.Errorf("approve an expired request: %v", err)
	}
	decided, _ := testDB.ListDecidedApprovals(ctx, a.ID, 0)
	if len(decided) != 1 || decided[0].Status != store.ApprovalExpired {
		t.Errorf("decided = %+v", decided)
	}
	// The device is not told an expiry is a decline.
	doc, err := testDB.ExceptionDocumentFor(ctx, a.ID, devA.ID, time.Now())
	if err != nil || len(doc.Decisions) != 0 {
		t.Errorf("decisions after expiry = %+v, %v", doc.Decisions, err)
	}
}

// GA11: "Approve once" makes a single-use grant, never longer than asked.
func TestApproveOnceMakesASingleUseGrant(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "ONCE-1")
	approver := testApprover(t, tenant)
	now := time.Now().UTC()

	week := fileTestException(t, tenant, device.ID, "asha", "1w")
	decided, g, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: week.ID, DecidedBy: approver, Once: true, Narrow: true,
	}, now)
	if err != nil || g == nil {
		t.Fatalf("approve once: %v", err)
	}
	if !g.Once || !decided.GrantedOnce || decided.GrantedDuration != "1d" ||
		!g.ExpiresAt.Equal(now.Add(24*time.Hour).Truncate(time.Microsecond)) || g.Destination != "drive.google.com" {
		t.Errorf("decided %+v grant %+v", decided, g)
	}
	// Asked for an hour: once within that hour, not a day.
	hour := fileTestException(t, tenant, device.ID, "asha2", "1h")
	_, g, err = testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: hour.ID, DecidedBy: approver, Once: true,
	}, now)
	if err != nil || g == nil || g.Duration != "1h" || !g.ExpiresAt.Equal(now.Add(time.Hour).Truncate(time.Microsecond)) {
		t.Fatalf("once on a 1h request = %+v, %v", g, err)
	}
	// M9: a single use is for the operation asked about -- its channel and
	// destination -- even when the approver did not tick "narrow".
	if g.Channel != "browser_upload" || g.Destination != "drive.google.com" {
		t.Errorf("once grant channel %q destination %q, want the request's", g.Channel, g.Destination)
	}
	// A time box is not narrowed to a channel.
	boxReq := fileTestException(t, tenant, device.ID, "asha3", "1h")
	_, box, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: boxReq.ID, DecidedBy: approver,
	}, now)
	if err != nil || box == nil || box.Channel != "" || box.Destination != "" {
		t.Fatalf("time box = %+v, %v", box, err)
	}
	doc, err := testDB.ExceptionDocumentFor(ctx, tenant.ID, device.ID, now)
	if err != nil || len(doc.Grants) != 3 {
		t.Errorf("document grants = %+v, %v", doc.Grants, err)
	}
	once := 0
	for _, dg := range doc.Grants {
		if dg.Once {
			once++
			if dg.Channel != "browser_upload" {
				t.Errorf("document once grant channel = %q", dg.Channel)
			}
		}
	}
	if once != 2 {
		t.Errorf("%d single-use grants in the document, want 2", once)
	}
}

// GA19: the request's context comes from the event it names, on the same
// device only.
func TestRequestContextComesFromItsOwnDevicesEvent(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "CTX-1")
	other := enrollTestDevice(t, tenant, "CTX-2")
	conn := adminConn(t)
	insert := func(dev uuid.UUID, eventID string) {
		t.Helper()
		if _, err := conn.Exec(ctx, `
			insert into events (id, tenant_id, device_id, event_id, occurred_at, channel, operation,
			                    verdict, risk_score, object_path, object_size, label, matches)
			values ($1, $2, $3, $4, now() - interval '5 minutes', 'browser_upload', 'upload', 'warn', 68,
			        'C:\Users\v\customer-master.csv', 421888, 'Restricted',
			        '{"pan": {"count": 88}, "aadhaar": {"count": 88, "confidence": 0.9}}')`,
			store.NewID(), tenant.ID, dev, eventID); err != nil {
			t.Fatal(err)
		}
	}
	insert(device.ID, "ev-own")
	insert(other.ID, "ev-other")

	pid := uuid.New()
	file := func(eventID string) store.ApprovalRequest {
		t.Helper()
		req, err := testDB.CreateExceptionRequest(ctx, tenant.ID, device.ID, store.ExceptionRequest{
			DedupeKey: "exception:" + uuid.NewString(), Channel: "browser_upload", ActorUser: "vikram",
			Message: "m", Reason: "Quarterly reconciliation", Duration: "1w", PolicyID: &pid,
			Destination: "drive.google.com", EventID: eventID,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := testDB.GetApprovalRequest(ctx, tenant.ID, req.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	own := file("ev-own")
	if own.ObjectPath != `C:\Users\v\customer-master.csv` || own.ObjectSize == nil || *own.ObjectSize != 421888 ||
		own.Matches["pan"] != 88 || own.Matches["aadhaar"] != 88 || own.Label != "Restricted" ||
		own.RiskScore == nil || *own.RiskScore != 68 || own.EventID != "ev-own" {
		t.Errorf("own context = %+v", own)
	}
	// Naming another device's event borrows nothing.
	borrowed := file("ev-other")
	if borrowed.ObjectPath != "" || borrowed.Matches != nil || borrowed.RiskScore != nil {
		t.Errorf("borrowed context = %+v", borrowed)
	}
	pending, _ := testDB.ListPendingApprovals(ctx, tenant.ID, 0)
	if len(pending) != 2 {
		t.Errorf("pending = %d", len(pending))
	}
}

// GA1/GA8: a domain is verified by one workspace at most, discovery answers
// only for verified domains, and another tenant cannot see or touch it.
func TestVerifiedDomainsAreExclusiveAndDiscoverable(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	byA, byB := testApprover(t, a), testApprover(t, b)
	domain := "acme-" + uuid.NewString()[:8] + ".example"

	da, err := testDB.AddTenantDomain(ctx, a.ID, domain, "0123456789abcdef0123", byA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.AddTenantDomain(ctx, a.ID, domain, "0123456789abcdef0124", byA); !errors.Is(err, store.ErrDomainExists) {
		t.Errorf("second add: %v", err)
	}
	db, err := testDB.AddTenantDomain(ctx, b.ID, domain, "0123456789abcdef0125", byB)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := testDB.TenantSlugForVerifiedDomain(ctx, domain); ok {
		t.Fatal("an unverified domain was discoverable")
	}
	if _, err := testDB.RecordDomainCheck(ctx, a.ID, da.ID, false, "no record yet", byA, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := testDB.RecordDomainCheck(ctx, a.ID, da.ID, true, "", byA, time.Now())
	if err != nil || got.VerifiedAt == nil || got.LastError != "" {
		t.Fatalf("verify = %+v, %v", got, err)
	}
	if slug, ok, err := testDB.TenantSlugForVerifiedDomain(ctx, "  "+domain+" "); err != nil || !ok || slug != a.Slug {
		t.Errorf("discovery = %q %v %v, want %q", slug, ok, err, a.Slug)
	}
	// B proving the same domain later is refused: one workspace per domain.
	if _, err := testDB.RecordDomainCheck(ctx, b.ID, db.ID, true, "", byB, time.Now()); !errors.Is(err, store.ErrDomainTaken) {
		t.Errorf("second workspace verify: %v", err)
	}
	// B cannot read or delete A's domain by id.
	if _, err := testDB.GetTenantDomain(ctx, b.ID, da.ID); !errors.Is(err, store.ErrDomainNotFound) {
		t.Errorf("B reads A's domain: %v", err)
	}
	if _, err := testDB.DeleteTenantDomain(ctx, b.ID, da.ID); !errors.Is(err, store.ErrDomainNotFound) {
		t.Errorf("B deletes A's domain: %v", err)
	}
	if n, first, _, _ := testDB.VerifiedDomainSummary(ctx, a.ID); n != 1 || first != domain {
		t.Errorf("summary = %d %q", n, first)
	}
	if n, _, _, _ := testDB.VerifiedDomainSummary(ctx, b.ID); n != 0 {
		t.Errorf("B summary = %d", n)
	}
}

// GA4: the feed filters by kind and time, and counts unread per kind over
// everything, not just the page.
func TestTheFeedFiltersByKindAndTimeAndCountsUnreadPerKind(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	user := testApprover(t, tenant)
	other := testApprover(t, tenant)
	now := time.Now().UTC().Truncate(time.Second)
	rows := []store.Notification{
		{UserID: user, Kind: "incident.overdue", Title: "a", CreatedAt: now.Add(-time.Hour)},
		{UserID: user, Kind: "incident.high", Title: "b", CreatedAt: now.Add(-2 * time.Hour)},
		{UserID: user, Kind: "approval.requested", Title: "c", CreatedAt: now.Add(-10 * 24 * time.Hour)},
		{UserID: other, Kind: "incident.high", Title: "not mine", CreatedAt: now},
	}
	if err := testDB.InsertNotifications(ctx, tenant.ID, rows); err != nil {
		t.Fatal(err)
	}
	all, err := testDB.FilteredNotifications(ctx, tenant.ID, user, store.NotificationFilter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if all.Unread != 3 || all.Matching != 3 || len(all.Rows) != 1 || all.UnreadByKind["incident.high"] != 1 {
		t.Errorf("all = %+v", all)
	}
	since := now.Add(-7 * 24 * time.Hour)
	week, _ := testDB.FilteredNotifications(ctx, tenant.ID, user, store.NotificationFilter{Since: &since})
	if week.Matching != 2 {
		t.Errorf("last 7 days = %d", week.Matching)
	}
	inc, _ := testDB.FilteredNotifications(ctx, tenant.ID, user, store.NotificationFilter{Kinds: []string{"incident.overdue", "incident.high"}})
	if inc.Matching != 2 {
		t.Errorf("incidents = %d", inc.Matching)
	}
	before := now.Add(-90 * time.Minute)
	page, _ := testDB.FilteredNotifications(ctx, tenant.ID, user, store.NotificationFilter{Before: &before})
	if page.Matching != 2 || page.Rows[0].Title != "b" {
		t.Errorf("before = %+v", page.Rows)
	}
}

// A notice claimed once is not claimed again, and claims are per tenant.
func TestNotificationClaimsAreOncePerTenant(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	for i, want := range []bool{true, false} {
		if got, err := testDB.ClaimNotification(ctx, a.ID, "patch.kev", "pkg-1"); err != nil || got != want {
			t.Errorf("claim %d = %v, %v", i, got, err)
		}
	}
	if got, _ := testDB.ClaimNotification(ctx, b.ID, "patch.kev", "pkg-1"); !got {
		t.Error("tenant B's claim was blocked by tenant A's")
	}
	if cs, _ := testDB.NotificationClaims(ctx, b.ID, "patch.kev", "pkg"); len(cs) != 1 {
		t.Errorf("B claims = %+v", cs)
	}
}
