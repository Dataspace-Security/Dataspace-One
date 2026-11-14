package store_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// TestSummaryRangeShapes pins the three windows and the trend each draws:
// hourly over a day, daily otherwise, and nothing else parses.
func TestSummaryRangeShapes(t *testing.T) {
	cases := []struct {
		raw     string
		window  time.Duration
		buckets int
	}{
		{"24h", 24 * time.Hour, 24},
		{"7d", 7 * 24 * time.Hour, 7},
		{"30d", 30 * 24 * time.Hour, 30},
	}
	for _, c := range cases {
		r, ok := store.ParseSummaryRange(c.raw)
		if !ok {
			t.Fatalf("%q did not parse", c.raw)
		}
		if r.Window() != c.window || r.Buckets() != c.buckets {
			t.Errorf("%q: window %v, buckets %d; want %v, %d", c.raw, r.Window(), r.Buckets(), c.window, c.buckets)
		}
		if r.Bucket()*time.Duration(r.Buckets()) != r.Window() {
			t.Errorf("%q: buckets do not tile the window", c.raw)
		}
	}
	for _, bad := range []string{"", "1d", "24H", "7days"} {
		if _, ok := store.ParseSummaryRange(bad); ok {
			t.Errorf("%q parsed; it must not", bad)
		}
	}
}
