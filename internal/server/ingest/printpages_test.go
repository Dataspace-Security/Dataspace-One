package ingest

import "testing"

// A page count belongs to a print job, within the column's range; no other
// channel has pages, whatever an endpoint sends.
func TestPrintPagesOnlyOnPrint(t *testing.T) {
	for _, c := range []struct {
		channel string
		in, out int
	}{
		{"print", 12, 12}, {"print", 0, 0}, {"print", -4, 0}, {"print", 5_000_000, 1_000_000},
		{"usb", 12, 0}, {"email", 3, 0},
	} {
		if got := printPages(c.channel, c.in); got != c.out {
			t.Errorf("printPages(%q, %d) = %d, want %d", c.channel, c.in, got, c.out)
		}
	}
}
