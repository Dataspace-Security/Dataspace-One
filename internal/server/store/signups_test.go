package store_test

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// CompleteSignup makes a tenant, its owner and a session from one verified
// code, and nothing at all from a wrong one.

// IncludedFeatures is the one shared source of the plan-to-gated-DLP-features
// mapping, and migration 0072's back-fill CASE is its database twin (applied
// and immutable, so it cannot call the function). This test keeps the two
// equal word for word: 0072's CASE gives team, enterprise and trial the five
// features and every other plan an empty array. For the paid plans that must
// also equal billing.Allows -- the request-path gate the entitlement row has
// to agree with, so a new tenant's row never says yes where its plan says no
// (and never the 0075-narrowed "over-granted trial" either).
func TestIncludedFeaturesMirrorsMigration0072(t *testing.T) {
	// 0072's array literal, order and all: ai_prompt, edm, siem, ticketing, sso.
	teamSet := []string{"ai_prompt", "edm", "siem", "ticketing", "sso"}
	none := []string{}
	cases := []struct {
		plan string
		want []string
	}{
		{"team", teamSet},
		{"enterprise", teamSet},
		{"trial", teamSet}, // 0072's "trial" is a tenants.plan value: the team-equivalent set
		{"starter", none},
		{"cancelled", none},
		{"platinum", none}, // unknown plan: nothing, never a typo unlocking paid features
		{"", none},
	}
	for _, c := range cases {
		if got := store.IncludedFeatures(c.plan); !reflect.DeepEqual(got, c.want) {
			t.Errorf("IncludedFeatures(%q) = %v, want 0072's %v", c.plan, got, c.want)
		}
	}
	// The paid plans, where the two authorities meet: the mapping equals what
	// the plan gate gives, feature for feature, in the console's order.
	for _, p := range []string{"starter", "team", "enterprise"} {
		want := []string{}
		for _, f := range billing.AllFeatures {
			if billing.Allows(p, f) {
				want = append(want, string(f))
			}
		}
		if got := store.IncludedFeatures(p); !reflect.DeepEqual(got, want) {
			t.Errorf("IncludedFeatures(%q) = %v, want the plan gate's %v", p, got, want)
		}
	}
}

func signupHash(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// A sign-up must leave a tenant operational from its first row: the
// entitlement 0072 back-filled for the tenants that existed when it ran is
// made in the sign-up's own transaction for the new one. The feature set is
// the chosen plan's -- the 0075-narrowed effective rule (a trial of starter
// holds none of the gated features, the 0072-era team-equivalent seed was
// the over-grant 0075 removed) -- so the row never says yes where the
// request path's plan gate says no.
func TestCompleteSignupSeedsDlpEntitlement(t *testing.T) {
	teamSet := []string{"ai_prompt", "edm", "siem", "ticketing", "sso"}
	none := []string{}
	cases := []struct {
		plan string
		want []string
	}{
		{"team", teamSet},
		{"enterprise", teamSet},
		{"starter", none},
	}
	for _, c := range cases {
		t.Run(c.plan, func(t *testing.T) {
			env := storetest.Start(t)
			ctx := t.Context()
			now := time.Now()
			slug := "store-entitle-" + uuid.NewString()[:8]

			s := newSignup(slug)
			s.Plan = c.plan
			created, err := env.DB.CreateSignup(ctx, s, signupHash("123456"), now)
			if err != nil {
				t.Fatal(err)
			}
			res, err := env.DB.CompleteSignup(ctx, created.ID, signupHash("123456"), "ua", "127.0.0.1", now)
			if err != nil {
				t.Fatal(err)
			}

			ent, err := env.DB.TenantEntitlement(ctx, res.Tenant.ID, "dlp")
			if err != nil {
				t.Fatalf("dlp entitlement for a fresh sign-up: %v", err)
			}
			if !reflect.DeepEqual(ent.AllowedFeatures, c.want) {
				t.Errorf("allowed_features = %v, want %v", ent.AllowedFeatures, c.want)
			}
			if ent.Seats != store.TrialSeatLimit {
				t.Errorf("seats = %d, want the trial's %d", ent.Seats, store.TrialSeatLimit)
			}
			if ent.Cycle != "monthly" {
				t.Errorf("cycle = %q, want the monthly default", ent.Cycle)
			}
			// Exactly one row, for the one product a plan includes. The patcher
			// product is a la carte, sold through the superadmin grant, and the
			// grant path creates its own row on first use.
			ents, err := env.DB.TenantEntitlements(ctx, res.Tenant.ID)
			if err != nil {
				t.Fatalf("tenant entitlements: %v", err)
			}
			if len(ents) != 1 || ents[0].Product != "dlp" {
				t.Errorf("entitlement rows = %+v, want exactly the dlp row", ents)
			}
		})
	}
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
	if billing.TrialEndsAt == nil || billing.TrialEndsAt.Sub(now) < 14*24*time.Hour || billing.TrialEndsAt.Sub(now) > 16*24*time.Hour {
		t.Errorf("trial_ends_at = %v, want about 15 days after %v", billing.TrialEndsAt, now)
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
