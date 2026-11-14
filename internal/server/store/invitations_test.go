package store_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func seedInviter(t *testing.T, env *storetest.Env, prefix string) (store.Tenant, store.User) {
	t.Helper()
	tenant := env.NewTenant(t, prefix)
	admin, err := env.DB.CreateUser(context.Background(), store.User{
		TenantID: tenant.ID, Email: "admin@" + prefix + ".example", Role: "admin",
	})
	if err != nil {
		t.Fatalf("create inviter: %v", err)
	}
	return tenant, admin
}

func codeHash(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

func TestCreateInvitationRefreshesTheOpenOneForTheSameAddress(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "inv-refresh-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	first, err := env.DB.CreateInvitation(ctx, tenant.ID, "Someone@Bank.example", "analyst", admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if first.Email != "someone@bank.example" {
		t.Errorf("email stored as %q, want lower-cased", first.Email)
	}
	second, err := env.DB.CreateInvitation(ctx, tenant.ID, "someone@bank.example", "auditor", admin.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Errorf("second invite got a new id; the open one should have been refreshed")
	}

	open, err := env.DB.ListOpenInvitations(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 {
		t.Fatalf("open = %d, want 1", len(open))
	}
	if open[0].Role != "auditor" || open[0].InvitedByEmail != admin.Email {
		t.Errorf("refreshed invitation = %+v", open[0])
	}
	if !open[0].ExpiresAt.After(first.ExpiresAt) {
		t.Errorf("refresh did not extend expiry: %v -> %v", first.ExpiresAt, open[0].ExpiresAt)
	}

	// Once accepted, the address can be invited afresh as a new row.
	if _, err := env.DB.AcceptInvitation(ctx, tenant.ID, first.ID, now); err != nil {
		t.Fatal(err)
	}
	third, err := env.DB.CreateInvitation(ctx, tenant.ID, "someone@bank.example", "analyst", admin.ID, now)
	if err != nil {
		t.Fatalf("re-invite after acceptance: %v", err)
	}
	if third.ID == first.ID {
		t.Error("an accepted invitation was reopened instead of a new one being created")
	}
}

func TestFindOpenInvitationHonoursExpiryRevocationAndTenant(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "inv-find-"+uuid.NewString())
	other := env.NewTenant(t, "inv-find-other-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	inv, err := env.DB.CreateInvitation(ctx, tenant.ID, "guest@bank.example", "analyst", admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.DB.FindOpenInvitation(ctx, tenant.Slug, "GUEST@bank.example", now); err != nil {
		t.Errorf("open invitation not found (case-insensitively): %v", err)
	}
	if _, err := env.DB.FindOpenInvitation(ctx, other.Slug, "guest@bank.example", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("another tenant's slug found the invitation: %v", err)
	}
	if _, err := env.DB.FindOpenInvitation(ctx, tenant.Slug, "guest@bank.example", now.Add(store.InvitationLifetime+time.Minute)); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("expired invitation still found: %v", err)
	}
	if err := env.DB.RevokeInvitation(ctx, tenant.ID, inv.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.FindOpenInvitation(ctx, tenant.Slug, "guest@bank.example", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("revoked invitation still found: %v", err)
	}
	if err := env.DB.ResendInvitation(ctx, tenant.ID, inv.ID, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("resend of a revoked invitation = %v, want ErrNoRows", err)
	}
	if _, err := env.DB.AcceptInvitation(ctx, tenant.ID, inv.ID, now); !errors.Is(err, store.ErrInvitationNotOpen) {
		t.Errorf("accept of a revoked invitation = %v, want ErrInvitationNotOpen", err)
	}
}

func TestInvitationOTPIsSpentLikeAUsersCode(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "inv-otp-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	inv, err := env.DB.CreateInvitation(ctx, tenant.ID, "code@bank.example", "analyst", admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}

	// No code issued yet: nothing verifies.
	if err := env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("123456"), now); !errors.Is(err, store.ErrOTPInvalid) {
		t.Errorf("verify before issue = %v, want ErrOTPInvalid", err)
	}
	if err := env.DB.CreateInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("123456"), now); err != nil {
		t.Fatal(err)
	}
	// Wrong guesses count; the right code still works before the cap.
	for i := 0; i < store.MaxOTPAttempts-1; i++ {
		if err := env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("000000"), now); !errors.Is(err, store.ErrOTPInvalid) {
			t.Fatalf("wrong guess %d = %v", i, err)
		}
	}
	if err := env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("123456"), now); err != nil {
		t.Fatalf("correct code after %d wrong guesses = %v", store.MaxOTPAttempts-1, err)
	}
	// Spent: never twice.
	if err := env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("123456"), now); !errors.Is(err, store.ErrOTPInvalid) {
		t.Errorf("reused code = %v, want ErrOTPInvalid", err)
	}

	// A fresh code expires with OTPLifetime, not with the invitation.
	if err := env.DB.CreateInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("654321"), now); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("654321"), now.Add(store.OTPLifetime+time.Second)); !errors.Is(err, store.ErrOTPInvalid) {
		t.Errorf("expired code = %v, want ErrOTPInvalid", err)
	}

	// Exhausting the cap spends the code even when the last guess is right.
	if err := env.DB.CreateInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("111111"), now); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < store.MaxOTPAttempts; i++ {
		_ = env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("999999"), now)
	}
	if err := env.DB.VerifyInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("111111"), now); !errors.Is(err, store.ErrOTPInvalid) {
		t.Errorf("correct code after the cap = %v, want ErrOTPInvalid", err)
	}

	// No code can be issued against a revoked invitation.
	if err := env.DB.RevokeInvitation(ctx, tenant.ID, inv.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.CreateInvitationOTP(ctx, tenant.ID, inv.ID, codeHash("222222"), now); !errors.Is(err, store.ErrInvitationNotOpen) {
		t.Errorf("issue against a revoked invitation = %v, want ErrInvitationNotOpen", err)
	}
}

func TestAcceptInvitationCreatesTheUserAndClosesTheInvitation(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "inv-accept-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	inv, err := env.DB.CreateInvitation(ctx, tenant.ID, "joiner@bank.example", "auditor", admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	user, err := env.DB.AcceptInvitation(ctx, tenant.ID, inv.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "joiner@bank.example" || user.Role != "auditor" || user.DisplayName != "" || user.TenantID != tenant.ID {
		t.Errorf("created user = %+v", user)
	}
	if _, err := env.DB.FindUser(ctx, tenant.Slug, "joiner@bank.example"); err != nil {
		t.Errorf("new user cannot be found for sign-in: %v", err)
	}
	got, err := env.DB.GetInvitation(ctx, tenant.ID, inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AcceptedAt == nil || got.Open(now) {
		t.Errorf("invitation not closed after acceptance: %+v", got)
	}
	if _, err := env.DB.AcceptInvitation(ctx, tenant.ID, inv.ID, now); !errors.Is(err, store.ErrInvitationNotOpen) {
		t.Errorf("second acceptance = %v, want ErrInvitationNotOpen", err)
	}
}

func TestAcceptInvitationReinstatesARemovedAccount(t *testing.T) {
	env := storetest.Start(t)
	tenant, admin := seedInviter(t, env, "inv-return-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	gone, err := env.DB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "returning@bank.example", Role: "admin", MayViewEvidence: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.RemoveUser(ctx, tenant.ID, gone.ID, now); err != nil {
		t.Fatal(err)
	}
	inv, err := env.DB.CreateInvitation(ctx, tenant.ID, "returning@bank.example", "analyst", admin.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	back, err := env.DB.AcceptInvitation(ctx, tenant.ID, inv.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if back.ID != gone.ID {
		t.Errorf("returning user got id %s, want the kept row %s", back.ID, gone.ID)
	}
	m, err := env.DB.GetMember(ctx, tenant.ID, gone.ID)
	if err != nil {
		t.Fatalf("returning member not a member: %v", err)
	}
	if m.Disabled || m.RemovedAt != nil || m.Role != "analyst" || m.MayViewEvidence {
		t.Errorf("returning member = %+v, want enabled at the invited role with no leftover grant", m)
	}
}

func TestInvitationsAreIsolatedByTenant(t *testing.T) {
	env := storetest.Start(t)
	tenantA, adminA := seedInviter(t, env, "inv-iso-a-"+uuid.NewString())
	tenantB, _ := seedInviter(t, env, "inv-iso-b-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	inv, err := env.DB.CreateInvitation(ctx, tenantA.ID, "x@bank.example", "analyst", adminA.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.GetInvitation(ctx, tenantB.ID, inv.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("tenant B read tenant A's invitation: %v", err)
	}
	if err := env.DB.RevokeInvitation(ctx, tenantB.ID, inv.ID, now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("tenant B revoked tenant A's invitation: %v", err)
	}
	if _, err := env.DB.AcceptInvitation(ctx, tenantB.ID, inv.ID, now); !errors.Is(err, store.ErrInvitationNotOpen) {
		t.Errorf("tenant B accepted tenant A's invitation: %v", err)
	}
	open, err := env.DB.ListOpenInvitations(ctx, tenantB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 0 {
		t.Errorf("tenant B lists %d of tenant A's invitations", len(open))
	}
}
