package maintenance

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func kinds(t *testing.T, db *store.DB, tenantID, userID uuid.UUID, kind notify.Kind) []store.Notification {
	t.Helper()
	rows, _, err := db.ListNotifications(context.Background(), tenantID, userID, false, 50)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Notification
	for _, n := range rows {
		if n.Kind == string(kind) {
			out = append(out, n)
		}
	}
	return out
}

// GA10: the sweep closes requests past their expiry, audits each on its own
// tenant's chain with no actor, and leaves the rest pending.
func TestExpireRequestsClosesAndAuditsEachRequest(t *testing.T) {
	env, _ := coverageEnv(t)
	ctx := context.Background()
	a, b := env.NewTenant(t, "alpha"), env.NewTenant(t, "beta")
	devA, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: a.ID, MachineID: "a1", Hostname: "a1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	devB, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: b.ID, MachineID: "b1", Hostname: "b1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	reqA, err := env.DB.CreateApprovalRequest(ctx, a.ID, devA.ID, "k-a", "ai_prompt", "asha", "m")
	if err != nil {
		t.Fatal(err)
	}
	reqB, err := env.DB.CreateApprovalRequest(ctx, b.ID, devB.ID, "k-b", "ai_prompt", "bilal", "m")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.AdminConn(t).Exec(ctx,
		`update approval_requests set expires_at = now() - interval '1 minute' where id = $1`, reqA.ID); err != nil {
		t.Fatal(err)
	}
	got, err := ExpireRequests(ctx, env.DB, time.Now())
	if err != nil || len(got) != 1 || got[0].ID != reqA.ID {
		t.Fatalf("expired = %+v, %v", got, err)
	}
	if again, _ := ExpireRequests(ctx, env.DB, time.Now()); len(again) != 0 {
		t.Errorf("expired twice: %+v", again)
	}
	auditA, _ := env.DB.ListAuditEntries(ctx, a.ID, store.AuditFilter{Action: "approval.expire"})
	auditB, _ := env.DB.ListAuditEntries(ctx, b.ID, store.AuditFilter{Action: "approval.expire"})
	if len(auditA) != 1 || auditA[0].TargetID != reqA.ID.String() || len(auditB) != 0 {
		t.Errorf("audit A %+v, B %+v", auditA, auditB)
	}
	if r, _ := env.DB.GetApprovalRequest(ctx, b.ID, reqB.ID); r.Status != store.ApprovalPending {
		t.Errorf("B's request = %s", r.Status)
	}
}

// Low 3: the expiry and its audit row commit together, per tenant, so two
// sweeps racing (one per replica) close each request once with one audit row.
func TestRacingExpirySweepsAuditEachRequestOnce(t *testing.T) {
	env, _ := coverageEnv(t)
	ctx := context.Background()
	a := env.NewTenant(t, "alpha")
	dev, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: a.ID, MachineID: "a1", Hostname: "a1", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		req, err := env.DB.CreateApprovalRequest(ctx, a.ID, dev.ID, fmt.Sprintf("k-%d", i), "ai_prompt", "asha", "m")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.AdminConn(t).Exec(ctx,
			`update approval_requests set expires_at = now() - interval '1 minute' where id = $1`, req.ID); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	counts := make(chan int, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := ExpireRequests(ctx, env.DB, time.Now())
			if err != nil {
				t.Error(err)
			}
			counts <- len(got)
		}()
	}
	wg.Wait()
	close(counts)
	total := 0
	for n := range counts {
		total += n
	}
	audit, _ := env.DB.ListAuditEntries(ctx, a.ID, store.AuditFilter{Action: "approval.expire"})
	if total != 5 || len(audit) != 5 {
		t.Errorf("expired %d, audit rows %d; want 5 and 5", total, len(audit))
	}
}

// GA3: a SIEM destination failing past the grace period is announced once
// per outage, and its recovery once, with the gap's length.
func TestSIEMDeliveryIsAnnouncedOncePerOutageAndOnRecovery(t *testing.T) {
	env, notifier := coverageEnv(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha")
	owner, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "owner@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	dest, err := env.DB.PutSIEMDestination(ctx, store.SIEMDestination{
		TenantID: tenant.ID, Name: "splunk", Kind: "syslog_tcp", URL: "collector.alpha.example:514", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := env.AdminConn(t)
	now := time.Now().UTC()
	okAt := now.Add(-30 * time.Minute)
	if _, err := conn.Exec(ctx, `update siem_destinations set last_ok_at = $2, last_error_at = $3, last_error = 'connection refused'
		where id = $1`, dest.ID, okAt, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := NotifySIEMDelivery(ctx, env.DB, notifier, tenant.ID, now); err != nil {
			t.Fatal(err)
		}
	}
	got := kinds(t, env.DB, tenant.ID, owner.ID, notify.SIEMDelivery)
	if len(got) != 1 || !strings.Contains(got[0].Title, "stopped") {
		t.Fatalf("after the outage = %+v", got)
	}
	// Delivered again a minute from now: 31 minutes after the last success.
	if _, err := conn.Exec(ctx, `update siem_destinations set last_ok_at = $2, last_error = null, last_error_at = null
		where id = $1`, dest.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := NotifySIEMDelivery(ctx, env.DB, notifier, tenant.ID, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	got = kinds(t, env.DB, tenant.ID, owner.ID, notify.SIEMDelivery)
	if len(got) != 2 || !strings.Contains(got[0].Title, "resumed") || !strings.Contains(got[0].Body, "31-minute gap") {
		t.Fatalf("after recovery = %+v", got)
	}

	// A plan pause is not an outage, and a fresh failure inside the grace
	// period is not yet worth a notice.
	if _, err := conn.Exec(ctx, `update siem_destinations set last_error_at = $2, last_error = 'Paused: SIEM export is on the Team plan.'
		where id = $1`, dest.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if sent, _ := NotifySIEMDelivery(ctx, env.DB, notifier, tenant.ID, now.Add(2*time.Hour)); len(sent) != 0 {
		t.Errorf("pause announced: %v", sent)
	}
}

type fakePatches struct{ st patch.PatchState }

func (f fakePatches) PatchState(context.Context, uuid.UUID, string) (patch.PatchState, error) {
	return f.st, nil
}

// GA3: a known-exploited patch still missing on a device is announced once;
// one that is installed everywhere, or not KEV, is not.
func TestKEVPatchesAreAnnouncedOnce(t *testing.T) {
	env, notifier := coverageEnv(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha")
	owner, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "owner@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	src := fakePatches{st: patch.PatchState{Updates: []patch.UpdateRow{
		{PackageID: "kb1", KB: "KB5051987", KEV: []patch.KEVEntry{{CVE: "CVE-2025-1"}}, Missing: 1},
		{PackageID: "kb2", KB: "KB5050000", KEV: []patch.KEVEntry{{CVE: "CVE-2025-2"}}, Missing: 0},
		{PackageID: "kb3", KB: "KB5040000", Missing: 4},
	}}}
	for range 2 {
		if _, err := NotifyKEVPatches(ctx, env.DB, src, notifier, tenant.ID); err != nil {
			t.Fatal(err)
		}
	}
	got := kinds(t, env.DB, tenant.ID, owner.ID, notify.PatchKEV)
	if len(got) != 1 || got[0].Title != "KB5051987 is known exploited (KEV)" || got[0].Body != "missing on 1 device" || got[0].Link != "/patches" {
		t.Errorf("KEV notices = %+v", got)
	}
}
