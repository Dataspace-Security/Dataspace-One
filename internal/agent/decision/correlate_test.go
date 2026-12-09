package decision

import (
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

func testCorrelator() (*Correlator, *time.Time) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	n := 0
	return NewCorrelator(func() time.Time { return now }, func() string {
		n++
		return fmt.Sprintf("c%d", n)
	}), &now
}

func usbCopy(at time.Time, file string) collector.Observation {
	return collector.Observation{
		Channel: "usb", Operation: "copy", OccurredAt: at,
		Actor:       collector.Actor{User: "asha", Process: "explorer.exe"},
		Object:      collector.Object{Path: `C:\work\` + file},
		Destination: collector.Destination{Kind: "removable", Volume: "E:", Serial: "S1", Path: `E:\backup\` + file},
	}
}

// The files of one copy share an id; a different destination, a pause past
// the idle window, or a producer's own id each start or keep a separate one.
func TestCorrelatorGroupsOneAction(t *testing.T) {
	c, now := testCorrelator()
	t0 := *now
	a := c.For(usbCopy(t0, "a.xlsx"))
	b := c.For(usbCopy(t0.Add(2*time.Second), "b.xlsx"))
	if a != b {
		t.Fatalf("two files of one copy got %q and %q", a, b)
	}

	other := usbCopy(t0.Add(3*time.Second), "c.xlsx")
	other.Destination.Serial, other.Destination.Volume = "S2", "F:"
	if got := c.For(other); got == a {
		t.Fatal("a copy to another stick joined the first action")
	}

	later := c.For(usbCopy(t0.Add(2*time.Second+CorrelationIdle+time.Second), "d.xlsx"))
	if later == a {
		t.Fatal("a copy after the idle window joined the earlier action")
	}

	own := usbCopy(t0.Add(4*time.Second), "e.xlsx")
	own.CorrelationID = "print-job-7"
	if got := c.For(own); got != "print-job-7" {
		t.Fatalf("a producer's own correlation id was replaced: %q", got)
	}
}

// One action cannot run forever: past the maximum span a steady trickle of
// files gets a new id.
func TestCorrelatorMaxSpan(t *testing.T) {
	c, now := testCorrelator()
	first := c.For(usbCopy(*now, "0"))
	var last string
	for i := 1; i <= int(CorrelationMaxSpan/(5*time.Second))+2; i++ {
		last = c.For(usbCopy(now.Add(time.Duration(i)*5*time.Second), fmt.Sprint(i)))
	}
	if last == first {
		t.Fatal("an action ran past the maximum span under one id")
	}
}

// The map stays bounded however many distinct actions there are.
func TestCorrelatorBounded(t *testing.T) {
	c, now := testCorrelator()
	for i := 0; i < correlationMaxKeys*2; i++ {
		obs := usbCopy(*now, "x")
		obs.Destination.Serial = fmt.Sprint(i)
		c.For(obs)
	}
	if len(c.open) > correlationMaxKeys {
		t.Fatalf("correlator holds %d actions, cap is %d", len(c.open), correlationMaxKeys)
	}
}
