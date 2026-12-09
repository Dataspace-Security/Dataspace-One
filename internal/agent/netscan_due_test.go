package agent

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// A scanner runs once per interval, never more often than the floor
// whatever the document says, and a clock that went backwards does not
// stall it forever.
func TestScanDue(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	s := protocol.NetworkScanSettings{IntervalHours: 24}
	if !scanDue(time.Time{}, s, now) {
		t.Fatal("never scanned: due")
	}
	if scanDue(now.Add(-23*time.Hour), s, now) || !scanDue(now.Add(-24*time.Hour), s, now) {
		t.Fatal("24-hour interval not honoured")
	}
	if scanDue(now.Add(-2*time.Hour), protocol.NetworkScanSettings{IntervalHours: 1}, now) {
		t.Fatal("an interval under the floor must not make it scan every hour")
	}
	if !scanDue(now.Add(48*time.Hour), s, now) {
		t.Fatal("a last-run time in the future (clock moved back) must not stall scanning")
	}
}
