package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/storetest"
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
