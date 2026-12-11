package siem

import (
	"testing"
	"time"
)

// A short-lived token is still cached for a while: renewing five minutes
// early must not leave a token under five minutes cached already expired.
func TestSentinelTokenCacheLifetime(t *testing.T) {
	for _, c := range []struct{ life, want time.Duration }{
		{time.Hour, 55 * time.Minute},
		{10 * time.Minute, 5 * time.Minute},
		{4 * time.Minute, 2 * time.Minute},
		{time.Minute, 30 * time.Second},
	} {
		if got := sentinelTokenCacheFor(c.life); got != c.want {
			t.Errorf("cache for a %v token = %v, want %v", c.life, got, c.want)
		}
		if got := sentinelTokenCacheFor(c.life); got <= 0 {
			t.Errorf("a %v token is cached already expired (%v)", c.life, got)
		}
	}
}
