package licensing_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/licensing"
)

// Offline renewal: the request names this deployment; a renewal must verify,
// be bound here, run later than the licence in force, and survive a restart.
func TestOfflineRenewal(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svc := h.load(t, h.seats(10))

	req, err := svc.Request(ctx)
	if err != nil || req.Deployment != h.deploy.ID.String() || req.LicenseID != "DS-TEST" || req.SeatsMax != 10 ||
		req.Format != licensing.RenewalRequestFormat {
		t.Fatalf("request = %+v %v", req, err)
	}

	next := h.seats(25)
	next.ID = "DS-TEST-2027"
	next.ExpiresAt = termEnd.AddDate(1, 0, 0)

	// Bound to another deployment.
	other := next
	other.Deployment = "00000000-0000-0000-0000-000000000001"
	if _, err := svc.Renew(ctx, h.licenceFor(t, other), "owner@x"); !errors.Is(err, licensing.ErrRenewalRefused) {
		t.Fatalf("other deployment: %v", err)
	}
	// Not later than the licence in force.
	same := h.seats(50)
	if _, err := svc.Renew(ctx, h.licenceFor(t, same), "owner@x"); !errors.Is(err, licensing.ErrRenewalRefused) {
		t.Fatalf("no later expiry: %v", err)
	}
	// Garbage.
	if _, err := svc.Renew(ctx, "not-a-licence", "owner@x"); !errors.Is(err, licensing.ErrRenewalRefused) {
		t.Fatalf("garbage: %v", err)
	}

	next.Deployment = h.deploy.ID.String()
	st, err := svc.Renew(ctx, h.licenceFor(t, next), "owner@x")
	if err != nil || st.ID != "DS-TEST-2027" || st.SeatsMax != 25 || !st.ExpiresAt.Equal(next.ExpiresAt) {
		t.Fatalf("renew = %+v %v", st, err)
	}

	// A restart loads the old file; the stored renewal takes over.
	restarted := h.load(t, h.seats(10))
	ok, err := restarted.LoadStoredRenewal(ctx)
	if err != nil || !ok {
		t.Fatalf("stored renewal: %v %v", ok, err)
	}
	if st, _ := restarted.State(ctx); st.ID != "DS-TEST-2027" || st.ExpiresAt.Before(time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("after restart = %+v", st)
	}

	// A nil service is the unlicensed deployment.
	var none *licensing.Service
	if _, err := none.Renew(ctx, "x", "y"); !errors.Is(err, licensing.ErrUnlicensed) {
		t.Fatalf("unlicensed: %v", err)
	}
}
