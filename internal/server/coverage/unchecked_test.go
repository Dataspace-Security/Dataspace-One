package coverage

import (
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestUncheckedActivityIsAGapAndOverflowsAreNot(t *testing.T) {
	now := time.Now()
	seen := now.Add(-time.Minute)
	base := store.DeviceCoverage{LastSeenAt: &seen, HealthReportedAt: &seen, ExtensionOK: true, EnrolledAt: now.Add(-time.Hour)}

	d := base
	d.WatchOverflows = 9 // rescanned: nothing went unchecked
	for _, g := range Derive(d, now, Options{}) {
		if g.Kind == GapUncheckedActivity {
			t.Fatalf("watch overflows alone raised %+v", g)
		}
	}

	d = base
	d.VerdictFailOpen, d.BrowserMissed = 3, 1
	var got *Gap
	for _, g := range Derive(d, now, Options{}) {
		if g.Kind == GapUncheckedActivity {
			got = &g
		}
	}
	if got == nil || got.Severity != "warning" ||
		!strings.Contains(got.Detail, "3 operations allowed without a decision") ||
		!strings.Contains(got.Detail, "1 browser check allowed") {
		t.Fatalf("gap = %+v", got)
	}
}
