package printjob_test

import "testing"

import "github.com/dataspace-security/dssone/internal/server/printjob"

func TestABlankPrinterIsDropped(t *testing.T) {
	got := printjob.Keep([]printjob.Row{{Printer: "", Jobs: 4}, {Printer: "Front desk", Jobs: 2}})
	if len(got) != 1 || got[0].Printer != "Front desk" || got[0].Jobs != 2 {
		t.Fatalf("rows = %+v", got)
	}
}
