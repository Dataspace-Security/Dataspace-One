package collectors

import "testing"

func TestMarkPrintRecordsTheJobAndDoesNotStampThePage(t *testing.T) {
	got := MarkPrint("ada@acme", "RESTRICTED")
	if got.Stamped {
		t.Fatal("Stamped = true without a printstamp ACK")
	}
	if confirmed := MarkPrintResult("ada@acme", "RESTRICTED", true); !confirmed.Stamped || confirmed.Line != got.Line {
		t.Fatalf("MarkPrintResult(true) = %+v", confirmed)
	}
	if got.Line != "ada@acme · RESTRICTED" {
		t.Fatalf("Line = %q", got.Line)
	}
	if got := MarkPrint("  ", ""); got.Line != "unidentified" || got.Stamped {
		t.Fatalf("empty mark = %+v", got)
	}
}
