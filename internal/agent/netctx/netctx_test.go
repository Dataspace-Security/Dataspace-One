package netctx

import (
	"net/netip"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
)

func TestFactsAreReusedWithinInterval(t *testing.T) {
	now := time.Unix(1000, 0)
	reads := 0
	r := &Reader{now: func() time.Time { return now }, read: func() policy.NetworkFacts {
		reads++
		return policy.NetworkFacts{Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	}}
	r.Facts()
	r.Facts()
	if reads != 1 {
		t.Fatalf("read %d times within the interval", reads)
	}
	now = now.Add(Interval)
	r.Facts()
	if reads != 2 {
		t.Fatalf("not read again after the interval")
	}
}

func TestReadDoesNotFail(t *testing.T) {
	// Whatever the machine has, Read must not panic, and never reports a
	// loopback address as a corporate fact.
	for _, a := range Read().Addrs {
		if a.IsLoopback() {
			t.Errorf("loopback address %s reported", a)
		}
	}
}
