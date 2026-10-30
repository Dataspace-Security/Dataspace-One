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
)

func hashOf(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

func seedOTPUser(t *testing.T, env *storetest.Env, prefix string) (store.Tenant, store.User) {
	t.Helper()
	tenant := env.NewTenant(t, prefix)
	user, err := env.DB.CreateUser(context.Background(), store.User{
		TenantID: tenant.ID, Email: prefix + "@bank.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return tenant, user
}

func TestVerifyOTPAcceptsTheCorrectCode(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-ok-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestVerifyOTPRejectsTheWrongCode(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-wrong-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatal(err)
	}
	err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("000000"), now)
	if !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("err = %v, want ErrOTPInvalid", err)
	}
}

// TestVerifyOTPCannotBeUsedTwice: a code that verified once must never
// verify again -- the same rule a payment nonce or a password-reset link
// follows, and for the same reason: a code forwarded, logged, or shoulder-
// surfed after use must be worthless.
func TestVerifyOTPCannotBeUsedTwice(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-once-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now)
	if !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("second verify err = %v, want ErrOTPInvalid", err)
	}
}

// TestVerifyOTPExpires: a code outstanding past OTPLifetime is refused even
// if it is correct -- it was never meant to be a standing credential.
func TestVerifyOTPExpires(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-expire-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(store.OTPLifetime + time.Minute)
	err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("123456"), later)
	if !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("err = %v, want ErrOTPInvalid", err)
	}
}

// TestVerifyOTPStopsAfterMaxAttempts: even the right code, tried after the
// budget is exhausted, is refused -- otherwise the attempt cap is decoration
// and an attacker just keeps guessing past it.
func TestVerifyOTPStopsAfterMaxAttempts(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-attempts-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < store.MaxOTPAttempts; i++ {
		err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("000000"), now)
		if !errors.Is(err, store.ErrOTPInvalid) {
			t.Fatalf("wrong-code attempt %d: err = %v, want ErrOTPInvalid", i, err)
		}
	}

	// The correct code, now that the budget is spent.
	err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("123456"), now)
	if !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("correct code after exhausting attempts: err = %v, want ErrOTPInvalid", err)
	}
}

// TestCreateOTPInvalidatesThePreviousCode: requesting a new code retires the
// old one immediately, the same way requesting a fresh password reset link
// retires the last one -- a code the user never used should not linger as a
// second valid answer.
func TestCreateOTPInvalidatesThePreviousCode(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-replace-"+uuid.NewString())
	ctx := context.Background()
	now := time.Now()

	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("111111"), now); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.CreateOTP(ctx, tenant.ID, user.ID, hashOf("222222"), now); err != nil {
		t.Fatal(err)
	}

	if err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("111111"), now); !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("the superseded code verified: err = %v", err)
	}
	if err := env.DB.VerifyOTP(ctx, tenant.ID, user.ID, hashOf("222222"), now); err != nil {
		t.Fatalf("the current code did not verify: %v", err)
	}
}

func TestVerifyOTPWithNoCodeIssuedIsInvalid(t *testing.T) {
	env := storetest.Start(t)
	tenant, user := seedOTPUser(t, env, "otp-none-"+uuid.NewString())

	err := env.DB.VerifyOTP(context.Background(), tenant.ID, user.ID, hashOf("123456"), time.Now())
	if !errors.Is(err, store.ErrOTPInvalid) {
		t.Fatalf("err = %v, want ErrOTPInvalid", err)
	}
}
