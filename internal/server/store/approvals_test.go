package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

func seedApprovalDevice(t *testing.T, env *storetest.Env, prefix string) (store.Tenant, store.Device) {
	t.Helper()
	ctx := context.Background()

	tenant := env.NewTenant(t, prefix)
	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: prefix + "-MACHINE-1",
		Hostname: prefix + "-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}
	return tenant, device
}

func TestCreateApprovalRequestFilesAPendingRequest(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-create-"+uuid.NewString())
	ctx := context.Background()

	req, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-1", "ai_prompt", "alice", "paste the Q3 forecast into ChatGPT")
	if err != nil {
		t.Fatal(err)
	}
	if req.Status != store.ApprovalPending {
		t.Fatalf("status = %q, want pending", req.Status)
	}

	pending, err := env.DB.ListPendingApprovals(ctx, tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].ID != req.ID {
		t.Fatalf("pending = %+v, want exactly the request just created", pending)
	}
}

// TestCreateApprovalRequestDedupesARetryWhilePending: a device retrying the
// same content every few seconds while nobody has decided yet must not flood
// the approver's queue with one row per retry.
func TestCreateApprovalRequestDedupesARetryWhilePending(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-dedupe-"+uuid.NewString())
	ctx := context.Background()

	first, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"same-content", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}
	second, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"same-content", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Fatalf("a retry of undecided content filed a second request (%s), want the same one (%s)",
			second.ID, first.ID)
	}

	pending, err := env.DB.ListPendingApprovals(ctx, tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending = %d requests, want exactly 1", len(pending))
	}
}

// TestCreateApprovalRequestFilesAFreshRequestAfterADecision: an approval from
// an earlier attempt is not standing permission forever -- once decided, the
// same content asked about again gets its own new request.
func TestCreateApprovalRequestFilesAFreshRequestAfterADecision(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-refile-"+uuid.NewString())
	ctx := context.Background()
	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"content-x", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.DecideApprovalRequest(ctx, tenant.ID, first.ID, true, admin.ID, "looks fine"); err != nil {
		t.Fatal(err)
	}

	second, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"content-x", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID {
		t.Fatal("a request for the same content after a decision reused the decided row instead of filing a new one")
	}
	if second.Status != store.ApprovalPending {
		t.Fatalf("new request status = %q, want pending", second.Status)
	}
}

func TestDecideApprovalRequestRecordsApprovalOrDenial(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-decide-"+uuid.NewString())
	ctx := context.Background()
	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	req, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-2", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}

	if err := env.DB.DecideApprovalRequest(ctx, tenant.ID, req.ID, false, admin.ID, "not for this data"); err != nil {
		t.Fatal(err)
	}

	got, err := env.DB.GetApprovalRequest(ctx, tenant.ID, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalDenied {
		t.Fatalf("status = %q, want denied", got.Status)
	}
	if got.DecidedBy == nil || *got.DecidedBy != admin.ID {
		t.Fatalf("decided_by = %v, want %s", got.DecidedBy, admin.ID)
	}
	if got.Note != "not for this data" {
		t.Fatalf("note = %q, want %q", got.Note, "not for this data")
	}
	if got.DecidedAt == nil {
		t.Fatal("decided_at not set")
	}

	pending, err := env.DB.ListPendingApprovals(ctx, tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending = %d, want 0 -- a decided request must leave the queue", len(pending))
	}
}

// TestDecideApprovalRequestRefusesADoubleDecision: a second decision on an
// already-decided request must never silently overwrite the first -- an
// approver's stale tab clicking Approve after someone else already denied it
// must not flip the outcome.
func TestDecideApprovalRequestRefusesADoubleDecision(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-double-"+uuid.NewString())
	ctx := context.Background()
	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	req, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-3", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.DecideApprovalRequest(ctx, tenant.ID, req.ID, false, admin.ID, "denied first"); err != nil {
		t.Fatal(err)
	}

	err = env.DB.DecideApprovalRequest(ctx, tenant.ID, req.ID, true, admin.ID, "approved second")
	if !errors.Is(err, store.ErrApprovalNotFound) {
		t.Fatalf("second decision err = %v, want ErrApprovalNotFound", err)
	}

	got, err := env.DB.GetApprovalRequest(ctx, tenant.ID, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalDenied {
		t.Fatalf("status = %q after a refused second decision, want it to stay denied", got.Status)
	}
}

func TestDecideApprovalRequestUnknownIDIsNotFound(t *testing.T) {
	env := storetest.Start(t)
	tenant, _ := seedApprovalDevice(t, env, "approve-unknown-"+uuid.NewString())
	ctx := context.Background()
	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	err = env.DB.DecideApprovalRequest(ctx, tenant.ID, uuid.New(), true, admin.ID, "")
	if !errors.Is(err, store.ErrApprovalNotFound) {
		t.Fatalf("err = %v, want ErrApprovalNotFound", err)
	}
}

func TestApprovalsDecidedSinceListsAcrossTenants(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-fanout-"+uuid.NewString())
	ctx := context.Background()
	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	req, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-4", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}

	before := time.Now()
	if err := env.DB.DecideApprovalRequest(ctx, tenant.ID, req.ID, true, admin.ID, ""); err != nil {
		t.Fatal(err)
	}

	ids, err := env.DB.ApprovalsDecidedSince(ctx, before)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range ids {
		if id == req.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("ApprovalsDecidedSince(%s) = %v, want it to include %s", before, ids, req.ID)
	}
}

// ListDecidedApprovals is the only way to read a decision -- who made it,
// when, and their own justification -- back once DecideApprovalRequest has
// moved a request out of ListPendingApprovals' queue. Newest first, and
// DecidedBy resolved to an email the same way Device.RetiredByEmail and
// Incident's own AssignedEmail/ResolvedEmail already are.
func TestListDecidedApprovalsReturnsResolvedRequestsNewestFirst(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-decided-"+uuid.NewString())
	ctx := context.Background()
	admin, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@bank.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	denied, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-decided-1", "ai_prompt", "alice", "message one")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.DecideApprovalRequest(ctx, tenant.ID, denied.ID, false, admin.ID, "not for this data"); err != nil {
		t.Fatal(err)
	}

	// A distinct dedupe key: the pending-request unique index only applies
	// while status = 'pending', but a second row makes the ordering
	// assertion below meaningful regardless.
	approved, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-decided-2", "browser_upload", "bob", "message two")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.DecideApprovalRequest(ctx, tenant.ID, approved.ID, true, admin.ID, "looks fine"); err != nil {
		t.Fatal(err)
	}

	stillPending, err := env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dedupe-decided-3", "ai_prompt", "carol", "message three")
	if err != nil {
		t.Fatal(err)
	}

	decided, err := env.DB.ListDecidedApprovals(ctx, tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(decided) != 2 {
		t.Fatalf("got %d decided requests, want 2", len(decided))
	}
	// approved was decided after denied, so it comes first.
	if decided[0].ID != approved.ID || decided[1].ID != denied.ID {
		t.Fatalf("decided ids = [%s, %s], want [%s, %s] (newest first)",
			decided[0].ID, decided[1].ID, approved.ID, denied.ID)
	}
	if decided[0].Status != store.ApprovalApproved || decided[0].Note != "looks fine" {
		t.Errorf("decided[0] = %+v, want status=approved note=%q", decided[0], "looks fine")
	}
	if decided[0].DecidedByEmail != "admin@bank.example" {
		t.Errorf("decided[0].DecidedByEmail = %q, want admin@bank.example", decided[0].DecidedByEmail)
	}
	if decided[1].Status != store.ApprovalDenied || decided[1].Note != "not for this data" {
		t.Errorf("decided[1] = %+v, want status=denied note=%q", decided[1], "not for this data")
	}
	if decided[1].DecidedByEmail != "admin@bank.example" {
		t.Errorf("decided[1].DecidedByEmail = %q, want admin@bank.example", decided[1].DecidedByEmail)
	}

	for _, d := range decided {
		if d.ID == stillPending.ID {
			t.Fatalf("a still-pending request appeared in ListDecidedApprovals: %+v", d)
		}
	}
}

func TestListDecidedApprovalsIsTenantScoped(t *testing.T) {
	env := storetest.Start(t)
	tenantA, deviceA := seedApprovalDevice(t, env, "approve-decided-scope-a-"+uuid.NewString())
	ctx := context.Background()
	adminA, err := env.DB.CreateUser(ctx, store.User{TenantID: tenantA.ID, Email: "admin@a.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	req, err := env.DB.CreateApprovalRequest(ctx, tenantA.ID, deviceA.ID,
		"dedupe-decided-scope", "ai_prompt", "alice", "message")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.DecideApprovalRequest(ctx, tenantA.ID, req.ID, true, adminA.ID, "fine"); err != nil {
		t.Fatal(err)
	}

	tenantB, _ := seedApprovalDevice(t, env, "approve-decided-scope-b-"+uuid.NewString())
	decided, err := env.DB.ListDecidedApprovals(ctx, tenantB.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(decided) != 0 {
		t.Fatalf("tenant B read %d of tenant A's decided approvals, want 0", len(decided))
	}
}
