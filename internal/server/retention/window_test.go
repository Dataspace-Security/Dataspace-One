package retention

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/maintenance"
)

// Three numbers have to agree or a late event is lost, or a partition is
// dropped and recreated every hour:
//
//   - ingest.MaxEventAge: how old an event may be and still be accepted;
//   - maintenance.EventPartitionMonthsBehind: how many past months always have
//     a partition to receive it (there is no default partition);
//   - ingestAcceptWindow: how far back the sweeper must leave partitions alone.
//
// They live in three packages that cannot import each other, so this is the one
// place they meet.
func TestTheSweeperKeepsEveryPartitionIngestStillAccepts(t *testing.T) {
	if got, want := ingest.MaxEventAge, time.Duration(Defaults.EventDays)*24*time.Hour; got != want {
		t.Errorf("ingest accepts events %s old but the default event retention is %s: "+
			"anything older would be stored and swept at once, anything younger refused", got, want)
	}

	monthStart := func(d time.Time, back int) time.Time {
		return time.Date(d.Year(), d.Month()-time.Month(back), 1, 0, 0, 0, 0, time.UTC)
	}

	// Every day for three years, since month lengths and the day within the
	// month are what make this arithmetic go wrong.
	for d := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC); d.Before(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)); d = d.AddDate(0, 0, 1) {
		oldest := monthStart(d, maintenance.EventPartitionMonthsBehind)

		// An event as old as ingest accepts must land in a partition that exists.
		if latest := d.Add(-ingest.MaxEventAge); latest.Before(oldest) {
			t.Fatalf("on %s an accepted event dated %s is before the oldest kept partition (%s): "+
				"it would have nowhere to be stored", d.Format("2006-01-02"), latest.Format("2006-01-02"), oldest.Format("2006-01-02"))
		}

		// And the sweeper must not drop the oldest partition maintenance keeps.
		oldestEnd := monthStart(d, maintenance.EventPartitionMonthsBehind-1)
		if !oldestEnd.After(d.Add(-ingestAcceptWindow)) {
			t.Fatalf("on %s the sweeper would drop the oldest partition maintenance keeps (it ends %s, "+
				"the window reaches back to %s), and maintenance would create it again within the hour",
				d.Format("2006-01-02"), oldestEnd.Format("2006-01-02"), d.Add(-ingestAcceptWindow).Format("2006-01-02"))
		}
	}
}
