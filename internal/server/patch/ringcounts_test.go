package patch

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// A failed target that still has retries left is in the ring's total and in
// neither the bad set nor the finished set. The ring therefore does not
// advance and does not auto-pause. P8: pending_reboot reports an outcome but
// is not a success.
func TestRetryableFailureHoldsTheRing(t *testing.T) {
	c := ringCounts{total: 3, verified: 1, restart: 1}
	if c.bad() != 0 {
		t.Fatalf("bad = %d, want 0: a retryable failure is not exhausted, unhealthy or lost", c.bad())
	}
	if c.good() != 1 || c.reporting() != 2 {
		t.Fatalf("good = %d reporting = %d, want 1 and 2 (P8: pending reboot is not good)", c.good(), c.reporting())
	}
	terminal := c.skipped + c.verified + c.exhausted
	if terminal+c.restart == c.total {
		t.Fatal("the ring looks finished; the retryable failure should hold it")
	}
	if c.overThreshold(10) {
		t.Fatal("a retryable failure must not trip the failure threshold")
	}

	lost := ringCounts{total: 2, verified: 1, lost: 1}
	if !lost.overThreshold(10) {
		t.Fatal("one lost device out of two should trip a 10% threshold")
	}
}

// P8: a ring whose machines are only waiting for a restart does not widen.
func TestPendingRebootDoesNotPromote(t *testing.T) {
	d := Deployment{NewDeployment: NewDeployment{Rings: make([]Ring, 2), MinSuccessPct: 90, AutoAdvance: true}}
	p := assessPromotion(d, ringCounts{total: 4, restart: 4}, time.Now(), store.RolloutWindow{})
	if p.Promote || p.Succeeded != 0 || p.Reporting != 4 {
		t.Fatalf("pending reboot must not count as success: %+v", p)
	}
	p = assessPromotion(d, ringCounts{total: 4, verified: 4}, time.Now(), store.RolloutWindow{})
	if !p.Promote {
		t.Fatalf("verified ring should widen: %+v", p)
	}
}
