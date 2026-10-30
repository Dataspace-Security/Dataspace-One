package store_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// CompleteSignup makes a tenant, its owner and a session from one verified
// code, and nothing at all from a wrong one.

func signupHash(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

func newSignup(slug string) store.Signup {
	return store.Signup{
		Email: "owner@" + slug + ".example", Name: "Owner", OrgName: "Org " + slug,
		Slug: slug, Region: "eu-central-1", Plan: "starter",
	}
}

func TestCompleteSignupMakesTenantOwnerAndSession(t *testing.T) {
	env := storetest.Start(t)
	ctx := t.Context()
	now := time.Now()
	slug := "store-signup-" + uuid.NewString()[:8]

	s, err := env.DB.CreateSignup(ctx, newSignup(slug), signupHash("123456"), now)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := env.DB.SlugAvailable(ctx, slug); !ok {
		t.Fatal("slug should stay available until the sign-up completes")
	}

	res, err := env.DB.CompleteSignup(ctx, s.ID, signupHash("123456"), "ua", "127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Tenant.Slug != slug || res.Owner.Role != "owner" || res.Owner.TenantID != res.Tenant.ID || res.Token == "" {
		t.Errorf("result = %+v", res)
	}
	if ok, _ := env.DB.SlugAvailable(ctx, slug); ok {
		t.Error("slug still available after the workspace was made")
	}

	// A trial of the chosen plan, not the plan itself: the account state
	// reads plan = 'trial' as "the trial clock applies", and pending_plan
	// is what the billing page converts to.
	billing, err := env.DB.BillingState(ctx, res.Tenant.ID)
	if err != nil {
		t.Fatalf("billing state: %v", err)
	}
	if billing.Plan != "trial" || billing.PendingPlan == nil || *billing.PendingPlan != "starter" {
		t.Errorf("new tenant plan = %q pending %v, want trial of starter", billing.Plan, billing.PendingPlan)
	}
	if billing.TrialEndsAt == nil || billing.TrialEndsAt.Sub(now) < 13*24*time.Hour {
		t.Errorf("trial_ends_at = %v, want about 14 days after %v", billing.TrialEndsAt, now)
	}

	// The session resolves to the owner, and the owner is findable the way
	// sign-in finds users.
	p, err := env.DB.LookupSession(ctx, res.Token, now)
	if err != nil {
		t.Fatalf("lookup session: %v", err)
	}
	if p.UserID != res.Owner.ID || p.TenantID != res.Tenant.ID || p.Role != "owner" {
		t.Errorf("session principal = %+v", p)
	}
	if _, err := env.DB.FindUser(ctx, slug, res.Owner.Email); err != nil {
		t.Errorf("find owner: %v", err)
	}

	// Spent: the same code never makes a second workspace.
	if _, err := env.DB.CompleteSignup(ctx, s.ID, signupHash("123456"), "ua", "127.0.0.1", now); !errors.Is(err, store.ErrSignupInvalid) {
		t.Errorf("second completion err = %v, want ErrSignupInvalid", err)
	}
}

func TestCompleteSignupCountsWrongGuessesAndBurns(t *testing.T) {
	env := storetest.Start(t)
	ctx := t.Context()
	now := time.Now()
	slug := "store-signup-" + uuid.NewString()[:8]

	s, err := env.DB.CreateSignup(ctx, newSignup(slug), signupHash("123456"), now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < store.MaxSignupAttempts; i++ {
		if _, err := env.DB.CompleteSignup(ctx, s.ID, signupHash("000000"), "ua", "", now); !errors.Is(err, store.ErrSignupInvalid) {
			t.Fatalf("wrong guess %d: err = %v, want ErrSignupInvalid", i, err)
		}
	}
	if _, err := env.DB.CompleteSignup(ctx, s.ID, signupHash("123456"), "ua", "", now); !errors.Is(err, store.ErrSignupInvalid) {
		t.Errorf("correct code after exhausting attempts: err = %v, want ErrSignupInvalid", err)
	}
	if ok, _ := env.DB.SlugAvailable(ctx, slug); !ok {
		t.Error("a burnt sign-up must not have made a tenant")
	}
}

func TestCompleteSignupExpiresAndRefusesATakenSlug(t *testing.T) {
	env := storetest.Start(t)
	ctx := t.Context()
	now := time.Now()

	expired, err := env.DB.CreateSignup(ctx, newSignup("store-signup-"+uuid.NewString()[:8]), signupHash("123456"), now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(store.SignupLifetime + time.Minute)
	if _, err := env.DB.CompleteSignup(ctx, expired.ID, signupHash("123456"), "ua", "", later); !errors.Is(err, store.ErrSignupInvalid) {
		t.Errorf("expired: err = %v, want ErrSignupInvalid", err)
	}

	existing := env.NewTenant(t, "store-signup-taken")
	taken, err := env.DB.CreateSignup(ctx, newSignup(existing.Slug), signupHash("123456"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.CompleteSignup(ctx, taken.ID, signupHash("123456"), "ua", "", now); !errors.Is(err, store.ErrSlugTaken) {
		t.Errorf("taken slug: err = %v, want ErrSlugTaken", err)
	}
}
