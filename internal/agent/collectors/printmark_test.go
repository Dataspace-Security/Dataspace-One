package collectors

import "testing"

func TestMarkPrintRecordsTheJobAndDoesNotStampThePage(t *testing.T) {
	got := MarkPrint("ada@acme", "RESTRICTED")
	if got.Stamped {
		t.Fatal("Stamped = true, the page was not stamped")
	}
	if got.Line != "ada@acme · RESTRICTED" {
		t.Fatalf("Line = %q", got.Line)
	}
	if got := MarkPrint("  ", ""); got.Line != "unidentified" || got.Stamped {
		t.Fatalf("empty mark = %+v", got)
	}
}
