package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func fileTestException(t *testing.T, tenant store.Tenant, device uuid.UUID, user, duration string) store.ApprovalRequest {
	t.Helper()
	pid := uuid.New()
	req, err := testDB.CreateExceptionRequest(context.Background(), tenant.ID, device, store.ExceptionRequest{
		DedupeKey: "exception:" + uuid.NewString(), Channel: "browser_upload", ActorUser: user,
		Message: "m", Reason: "a good enough reason", Duration: duration, PolicyID: &pid,
		Destination: "drive.google.com",
	})
	if err != nil {
		t.Fatalf("file exception: %v", err)
	}
	return req
}

func testApprover(t *testing.T, tenant store.Tenant) uuid.UUID {
	t.Helper()
	u, err := testDB.CreateUser(context.Background(), store.User{
		TenantID: tenant.ID, Email: "approver-" + uuid.NewString() + "@alpha.example", Role: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestApprovingAnExceptionMakesOneGrantAndNeverLengthensIt(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "EXC-1")
	approver := testApprover(t, tenant)
	now := time.Now().UTC()

	req := fileTestException(t, tenant, device.ID, "asha@alpha.example", "1d")
	if _, _, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: req.ID, DecidedBy: approver, Duration: "1w",
	}, now); !errors.Is(err, store.ErrExceptionLonger) {
		t.Fatalf("lengthen: %v, want ErrExceptionLonger", err)
	}
	decided, g, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: req.ID, DecidedBy: approver, Narrow: false,
	}, now)
	if err != nil || g == nil {
		t.Fatalf("approve: %v", err)
	}
	if decided.Status != store.ApprovalApproved || decided.GrantedDuration != "1d" ||
		!g.ExpiresAt.Equal(now.Add(24*time.Hour).Truncate(time.Microsecond)) || g.Destination != "" {
		t.Errorf("decided %+v grant %+v", decided, g)
	}
	// Decided once: a second approval finds nothing pending.
	if _, _, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: req.ID, DecidedBy: approver,
	}, now); !errors.Is(err, store.ErrApprovalNotFound) {
		t.Errorf("second approval: %v", err)
	}

	// An approve verdict's request is not an exception request.
	plain, err := testDB.CreateApprovalRequest(ctx, tenant.ID, device.ID, "plain-"+uuid.NewString(), "ai_prompt", "", "m")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: plain.ID, DecidedBy: approver,
	}, now); !errors.Is(err, store.ErrNotAnException) {
		t.Errorf("plain approval: %v", err)
	}
}

func TestAnotherTenantCannotSeeOrRevokeAGrant(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "alpha")
	b := newTenant(t, "beta")
	device := enrollTestDevice(t, a, "EXC-2")
	req := fileTestException(t, a, device.ID, "", "1h")
	_, g, err := testDB.ApproveException(ctx, a.ID, store.ApproveExceptionInput{ApprovalID: req.ID, DecidedBy: testApprover(t, a)}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.RevokeExceptionGrant(ctx, b.ID, g.ID, testApprover(t, b), ""); !errors.Is(err, store.ErrExceptionGrantNotFound) {
		t.Errorf("tenant B revoke: %v", err)
	}
	if list, err := testDB.ListExceptionGrants(ctx, b.ID, false, 0); err != nil || len(list) != 0 {
		t.Errorf("tenant B list = %d, %v", len(list), err)
	}
	// B naming A's device gets nothing of A's: the state row's foreign key is
	// (tenant, device), so the read fails rather than returning anything.
	if doc, err := testDB.ExceptionDocumentFor(ctx, b.ID, device.ID, time.Now()); err == nil && len(doc.Grants) != 0 {
		t.Errorf("tenant B read A's device document: %+v", doc)
	}
}

func TestErasingAPersonEndsTheirExceptions(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "EXC-3")
	who := "erase-" + uuid.NewString() + "@alpha.example"
	req := fileTestException(t, tenant, device.ID, who, "1w")
	if _, _, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{ApprovalID: req.ID, DecidedBy: testApprover(t, tenant)}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rec, err := testDB.FindSubjectData(ctx, tenant.ID, who)
	if err != nil || len(rec.ExceptionGrants) != 1 {
		t.Fatalf("subject grants = %d, %v", len(rec.ExceptionGrants), err)
	}
	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, who)
	if err != nil || counts.ExceptionGrants != 1 {
		t.Fatalf("erase = %+v, %v", counts, err)
	}
	doc, err := testDB.ExceptionDocumentFor(ctx, tenant.ID, device.ID, time.Now())
	if err != nil || len(doc.Grants) != 1 || doc.Grants[0].ActorUser == who || doc.Grants[0].ActorUser == "" {
		t.Errorf("after erasure the grant is %+v (%v); want it scoped to nobody", doc.Grants, err)
	}
}

func TestOfflineCodesDrawSuccessiveNumbersPerDevice(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	one := enrollTestDevice(t, tenant, "EXC-4")
	two := enrollTestDevice(t, tenant, "EXC-5")
	now := time.Now().UTC()
	issue := func(device uuid.UUID) int64 {
		g, err := testDB.CreateOfflineCodeGrant(ctx, tenant.ID, store.OfflineCodeGrant{
			DeviceID: device, PolicyID: uuid.New(), PolicyName: "P", Duration: "1h",
			ExpiresAt: now.Add(time.Hour), CreatedBy: uuid.New(),
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		return *g.CodeSeq
	}
	if a, b, c := issue(one.ID), issue(one.ID), issue(two.ID); a != 1 || b != 2 || c != 1 {
		t.Errorf("sequences = %d %d %d, want 1 2 1", a, b, c)
	}
}

// L-4: an approve-once grant carries the operation its request was filed for.
func TestApproveOnceCarriesTheRequestsOperation(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "ONCE-OP")
	approver := testApprover(t, tenant)
	pid := uuid.New()
	file := func(op string) store.ApprovalRequest {
		req, err := testDB.CreateExceptionRequest(ctx, tenant.ID, device.ID, store.ExceptionRequest{
			DedupeKey: "exception:" + uuid.NewString(), Channel: "browser_upload", ActorUser: "asha",
			Message: "m", Reason: "a good enough reason", Duration: "1h", PolicyID: &pid,
			Destination: "drive.google.com", Operation: op,
		})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	_, g, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: file("upload").ID, DecidedBy: approver, Once: true,
	}, time.Now())
	if err != nil || g == nil || g.Operation != "upload" || g.Channel != "browser_upload" {
		t.Fatalf("once grant = %+v, %v; want operation upload on browser_upload", g, err)
	}
	// A time box is not narrowed to an operation; an older agent's request
	// names none.
	_, box, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: file("upload").ID, DecidedBy: approver,
	}, time.Now())
	if err != nil || box == nil || box.Operation != "" {
		t.Fatalf("time box = %+v, %v", box, err)
	}
	_, old, err := testDB.ApproveException(ctx, tenant.ID, store.ApproveExceptionInput{
		ApprovalID: file("").ID, DecidedBy: approver, Once: true,
	}, time.Now())
	if err != nil || old == nil || old.Operation != "" {
		t.Fatalf("once grant from an older agent = %+v, %v", old, err)
	}
}
