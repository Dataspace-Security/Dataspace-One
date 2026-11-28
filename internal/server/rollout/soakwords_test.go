package rollout_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rollout"
)

// TestSoakWords: the reason a ring waits reached the console as Go's
// "30m0s". It reads as people write a duration.
func TestSoakWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Minute:                "30 min",
		29*time.Minute + 40*time.Second: "30 min",
		time.Hour:                       "1 h",
		time.Hour + 5*time.Minute:       "1 h 5 min",
		27 * time.Hour:                  "1 d 3 h",
		48 * time.Hour:                  "2 d",
		10 * time.Second:                "under a minute",
		-time.Minute:                    "under a minute",
	} {
		if got := rollout.SoakWords(d); got != want {
			t.Errorf("SoakWords(%s) = %q, want %q", d, got, want)
		}
	}
}
