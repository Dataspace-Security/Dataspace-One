package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

// Break-glass through the HTTP surface and the sweeper (FEAT-004). Fixtures
// follow authz_test.go: newAuthzFixture gives an owner and analysts on top of
// the default admin / analyst / auditor principals.
//
// These tests need Postgres (storetest.Start) and were written without being
// run; CI is the first run.

const bgReason = "production incident INC-4821 needs the patch pushed"

// bgActivate asks for elevation as token and returns the recorder.
func bgActivate(t *testing.T, f *fixture, token string, reason string, minutes int) *httptest.ResponseRecorder {
	t.Helper()
	return f.sendJSON(t, http.MethodPost, "/api/v1/break-glass", token,
		map[string]any{"reason": reason, "minutes": minutes})
}

// bgSweeper builds a break-glass service with a full set of alert sinks and
// an injected clock, over the same database the fixture's server uses.
func bgSweeper(f *fixture, now func() time.Time) *breakglass.Service {
	log := slog.New(slog.DiscardHandler)
	wh := webhooks.New(f.env.DB, f.sealer, siem.ReachPrivate, "https://console.example", nil)
	nt := notify.New(f.env.DB, notify.Options{Mailer: f.mailer, Sealer: f.sealer, Reach: siem.ReachPrivate, Log: log})
	return breakglass.New(f.env.DB, breakglass.Options{Webhooks: wh, Notify: nt, Log: log, Now: now})
}

func TestBreakGlassReasonTooShortIsRefused(t *testing.T) {
	az := newAuthzFixture(t)

	rec := bgActivate(t, az.fixture, "token-a-analyst", "too short", 30) // 9 characters
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a 9-character reason = %d, want 400: %s", rec.Code, rec.Body)
	}
	// Whitespace padding must not count towards the 15.
	rec = bgActivate(t, az.fixture, "token-a-analyst", "   short reason    ", 30)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a padded 12-character reason = %d, want 400: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 0 {
		t.Errorf("a refused request left %d activate audit rows", n)
	}
}

func TestBreakGlassOverTwoHoursIsRefused(t *testing.T) {
	az := newAuthzFixture(t)

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 121)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("121 minutes = %d, want 400: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 0 {
		t.Errorf("a refused request left %d activate audit rows", n)
	}
	// The limit itself is allowed.
	if rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 120); rec.Code != http.StatusCreated {
		t.Fatalf("120 minutes = %d, want 201: %s", rec.Code, rec.Body)
	}
}

func TestAnAuditorCannotTakeBreakGlass(t *testing.T) {
	az := newAuthzFixture(t)

	rec := bgActivate(t, az.fixture, "token-a-auditor", bgReason, 30)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("auditor activating = %d, want 403: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 0 {
		t.Errorf("a refused auditor left %d activate audit rows", n)
	}
}

func TestASecondLiveGrantIsRefusedWithConflict(t *testing.T) {
	az := newAuthzFixture(t)

	if rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30); rec.Code != http.StatusCreated {
		t.Fatalf("first grant = %d: %s", rec.Code, rec.Body)
	}
	// No extension: asking again, with a fresh reason, while one is live.
	rec := bgActivate(t, az.fixture, "token-a-analyst", "a different and long enough reason", 60)
	if rec.Code != http.StatusConflict {
		t.Fatalf("second grant = %d, want 409: %s", rec.Code, rec.Body)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 1 {
		t.Errorf("activate audit rows = %d, want 1", n)
	}
}

// Two requests racing for the same user: the user row lock in the activating
// transaction means exactly one wins.
func TestTwoConcurrentActivationsGiveOneGrantAndOneConflict(t *testing.T) {
	az := newAuthzFixture(t)

	const racers = 2
	codes := make([]int, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload, _ := json.Marshal(map[string]any{"reason": bgReason, "minutes": 30})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/break-glass", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer token-a-analyst")
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			az.server.ServeHTTP(rec, req)
			codes[i] = rec.Code
		}()
	}
	wg.Wait()

	var created, conflicts int
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicts++
		}
	}
	if created != 1 || conflicts != 1 {
		t.Fatalf("statuses = %v, want one 201 and one 409", codes)
	}
	if n := az.countAudit(t, "break_glass.activate"); n != 1 {
		t.Errorf("activate audit rows = %d, want 1", n)
	}
}

// One request produces the audit row, the webhook event and the owner's
// in-app notification.
func TestActivationWritesAuditWebhookAndOwnerNotification(t *testing.T) {
	az := newAuthzFixture(t)
	rx := newHookReceiver(t, http.StatusOK)
	if rec, _ := az.createWebhook(t, "token-a", rx.URL, "breakglass.activated"); rec.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", rec.Code, rec.Body)
	}

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d: %s", rec.Code, rec.Body)
	}
	grant := decode(t, rec.Body)
	grantID, _ := grant["id"].(string)
	if grantID == "" {
		t.Fatalf("no grant id in %v", grant)
	}

	// Audit row, with the reason.
	if n := az.countAudit(t, "break_glass.activate"); n != 1 {
		t.Fatalf("activate audit rows = %d, want 1", n)
	}
	detail := az.lastAuditDetail(t, "break_glass.activate")
	if detail["reason"] != bgReason {
		t.Errorf("audit detail reason = %v, want %q", detail["reason"], bgReason)
	}

	// Webhook event.
	rows := az.webhookDeliveries(t, "token-a")
	if len(rows) != 1 || rows[0]["event"] != "breakglass.activated" {
		t.Fatalf("deliveries = %v", rows)
	}

	// Owner notification, and nobody in another tenant.
	feed := decode(t, az.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-a-owner").Body)
	if feed["unread"] != float64(1) {
		t.Fatalf("owner feed = %v, want one unread", feed)
	}
	row := feed["notifications"].([]any)[0].(map[string]any)
	if row["title"] != "Break-glass access started" {
		t.Errorf("notification = %v", row)
	}
	if feed := decode(t, az.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-b").Body); feed["unread"] != float64(0) {
		t.Errorf("another tenant heard about it: %v", feed)
	}

	// The holder sees the grant; the audit chain is intact.
	list := decode(t, az.do(t, http.MethodGet, "/api/v1/break-glass", "token-a-analyst").Body)
	if grants, _ := list["grants"].([]any); len(grants) != 1 {
		t.Errorf("holder's grants = %v", list)
	}
	if _, err := az.env.DB.VerifyAuditChain(context.Background(), az.tenantA.ID); err != nil {
		t.Errorf("audit chain: %v", err)
	}
}

// An elevated analyst gains the admin set minus rbac.manage and
// approval.configure.
func TestElevatedAnalystCanApprovePatchesButNotAdministerAccess(t *testing.T) {
	az := newAuthzFixture(t)
	patchApprove := func() int {
		return az.sendJSON(t, http.MethodPost, "/api/v1/patch/packages/p1/approve", "token-a-analyst", map[string]any{}).Code
	}
	createRole := func() int {
		return az.sendJSON(t, http.MethodPost, "/api/v1/rbac/roles", "token-a-analyst",
			map[string]any{"name": "sneaky", "permissions": []string{"patch.approve"}}).Code
	}
	setApprovalMode := func() int {
		return az.sendJSON(t, http.MethodPut, "/api/v1/change-approvals/settings", "token-a-analyst",
			map[string]any{"action": "retention.change", "mode": "direct"}).Code
	}

	if got := patchApprove(); got != http.StatusForbidden {
		t.Fatalf("before elevation, analyst approving a patch = %d, want 403", got)
	}
	if rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30); rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d: %s", rec.Code, rec.Body)
	}

	if got := patchApprove(); !guardAllows(got) {
		t.Errorf("elevated analyst approving a patch = %d, want past the guard", got)
	}
	if got := createRole(); got != http.StatusForbidden {
		t.Errorf("elevated analyst creating an RBAC role = %d, want 403", got)
	}
	if got := setApprovalMode(); got != http.StatusForbidden {
		t.Errorf("elevated analyst changing approval settings = %d, want 403", got)
	}
	// And it cannot mint a second grant for itself.
	if rec := bgActivate(t, az.fixture, "token-a-analyst", "another long enough reason", 30); rec.Code != http.StatusConflict {
		t.Errorf("second grant while elevated = %d, want 409", rec.Code)
	}
}

// Expiry is a comparison on every read. The sweeper never runs in this test
// and the very next request after expires_at is still refused.
func TestExpiryIsEnforcedAtReadTimeWithoutTheSweeper(t *testing.T) {
	az := newAuthzFixture(t)
	patchApprove := func() int {
		return az.sendJSON(t, http.MethodPost, "/api/v1/patch/packages/p1/approve", "token-a-analyst", map[string]any{}).Code
	}

	if rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30); rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d: %s", rec.Code, rec.Body)
	}

	// The clock the elevation hook reads. The grant itself was stamped with
	// the real clock, so moving this one past expires_at is "time passing".
	var mu sync.Mutex
	var offset time.Duration
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return time.Now().Add(offset)
	}
	az.server.SetElevation(breakglass.New(az.env.DB, breakglass.Options{
		Log: slog.New(slog.DiscardHandler), Now: clock,
	}))

	if got := patchApprove(); !guardAllows(got) {
		t.Fatalf("inside the window, patch approve = %d, want past the guard", got)
	}

	mu.Lock()
	offset = 31 * time.Minute
	mu.Unlock()

	if got := patchApprove(); got != http.StatusForbidden {
		t.Errorf("one minute after expiry, patch approve = %d, want 403 with no sweeper having run", got)
	}
	if n := az.countAudit(t, "break_glass.expire"); n != 0 {
		t.Errorf("expire audit rows = %d; nothing should have swept", n)
	}
}

// The sweeper only audits and announces. It writes exactly one
// break_glass.expire row per grant and a second pass finds nothing.
func TestSweeperAuditsAnExpiryOnceAndIsIdempotent(t *testing.T) {
	az := newAuthzFixture(t)
	ctx := context.Background()

	// The sweep is a deployment-wide worker (ExpiredBreakGlassIDs carries no
	// tenant filter), so it sees every tenant's grants in this binary's
	// shared database. The earlier break-glass tests in this file leave
	// live 30-minute grants that fall due inside this test's +1h window
	// and would skew "want 1". Clear the table first: this file is the
	// only user of break_glass_grants in the package, and every prior
	// test has finished its assertions. Cascade: the reviews (0220) hang
	// off the grants.
	if _, err := az.env.AdminConn(t).Exec(ctx, `truncate break_glass_grants cascade`); err != nil {
		t.Fatalf("clear stale grants: %v", err)
	}

	if rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30); rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d: %s", rec.Code, rec.Body)
	}
	svc := bgSweeper(az.fixture, time.Now)

	// Not yet expired: nothing to do.
	if n, err := svc.SweepExpired(ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("sweep before expiry = %d, %v; want 0, nil", n, err)
	}

	later := time.Now().Add(time.Hour)
	n, err := svc.SweepExpired(ctx, later)
	if err != nil || n != 1 {
		t.Fatalf("first sweep = %d, %v; want 1, nil", n, err)
	}
	if got := az.countAudit(t, "break_glass.expire"); got != 1 {
		t.Fatalf("expire audit rows after the first pass = %d, want 1", got)
	}

	n, err = svc.SweepExpired(ctx, later.Add(time.Minute))
	if err != nil || n != 0 {
		t.Fatalf("second sweep = %d, %v; want 0, nil", n, err)
	}
	if got := az.countAudit(t, "break_glass.expire"); got != 1 {
		t.Errorf("expire audit rows after the second pass = %d, want still 1", got)
	}

	// Ending is announced to the owner too.
	feed := decode(t, az.do(t, http.MethodGet, "/api/v1/me/notifications?unread=1", "token-a-owner").Body)
	var ended bool
	for _, r := range feed["notifications"].([]any) {
		if r.(map[string]any)["title"] == "Break-glass access ended" {
			ended = true
		}
	}
	if !ended {
		t.Errorf("owner was not told the grant ended: %v", feed)
	}
}

// A grant ended by revoke has its own audit row and is not swept again.
func TestARevokedGrantIsNotAuditedAgainBySweeper(t *testing.T) {
	az := newAuthzFixture(t)

	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d: %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	rec = az.sendJSON(t, http.MethodPost, "/api/v1/break-glass/"+id+"/revoke", "token-a-owner", map[string]any{"why": "drill over"})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body)
	}

	svc := bgSweeper(az.fixture, time.Now)
	if n, err := svc.SweepExpired(context.Background(), time.Now().Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("sweep after revoke = %d, %v; want 0, nil", n, err)
	}
	if got := az.countAudit(t, "break_glass.revoke"); got != 1 {
		t.Errorf("revoke audit rows = %d, want 1", got)
	}
	if got := az.countAudit(t, "break_glass.expire"); got != 0 {
		t.Errorf("expire audit rows = %d, want 0 for a revoked grant", got)
	}
}

// After activation, revoke, expiry and refusals, the tenant chain still
// verifies from genesis.
func TestAuditChainStillVerifiesAfterBreakGlassOperations(t *testing.T) {
	az := newAuthzFixture(t)
	ctx := context.Background()

	// Two refusals, a grant, then a conflict.
	bgActivate(t, az.fixture, "token-a-analyst", "short", 30)
	bgActivate(t, az.fixture, "token-a-auditor", bgReason, 30)
	rec := bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30)
	bgActivate(t, az.fixture, "token-a-analyst", bgReason, 30)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate = %d: %s", rec.Code, rec.Body)
	}
	svc := bgSweeper(az.fixture, time.Now)
	if _, err := svc.SweepExpired(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if _, err := svc.SweepExpired(ctx, time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("second sweep: %v", err)
	}

	if _, err := az.env.DB.VerifyAuditChain(ctx, az.tenantA.ID); err != nil {
		t.Fatalf("audit chain does not verify: %v", err)
	}
}

// BG-1: the list says whether the caller could start emergency access at
// all, so the console offers the form only to those the server would let
// through: the analyst (built in), never the owner or admin (who already
// hold the set) or the auditor.
func TestTheBreakGlassListSaysWhetherTheCallerMayRequest(t *testing.T) {
	az := newAuthzFixture(t)
	for token, want := range map[string]bool{
		"token-a-analyst": true,
		"token-a":         false, // the admin
		"token-a-auditor": false,
	} {
		rec := az.do(t, http.MethodGet, "/api/v1/break-glass", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", token, rec.Code, rec.Body)
		}
		if got := decode(t, rec.Body)["may_request"]; got != want {
			t.Errorf("%s: may_request = %v, want %v", token, got, want)
		}
	}
}
