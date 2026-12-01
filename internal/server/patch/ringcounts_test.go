package patch

import "testing"

// A failed target that still has retries left is in the ring's total and in
// neither the bad set nor the finished set. The ring therefore does not
// advance and does not auto-pause. pending_reboot is finished (good) by design.
func TestRetryableFailureHoldsTheRing(t *testing.T) {
	c := ringCounts{total: 3, verified: 1, restart: 1}
	if c.bad() != 0 {
		t.Fatalf("bad = %d, want 0: a retryable failure is not exhausted, unhealthy or lost", c.bad())
	}
	if c.good() != 2 {
		t.Fatalf("good = %d, want 2 (verified + pending reboot)", c.good())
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
