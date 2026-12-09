package releases

import "testing"

func TestBetaEntriesCarryTheirChannelAndStableHidesThem(t *testing.T) {
	src := "## 2027.1.1 — 2027-01-05\n\n### [feature] [beta] Try the new thing\nBody.\n\n### [fix] A stable fix\nBody.\n"
	entries, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if entries[0].Channel != ChannelBeta || entries[0].Title != "Try the new thing" || entries[1].Channel != ChannelStable {
		t.Fatalf("entries = %+v", entries)
	}
	if got := ForChannel(entries, ChannelStable); len(got) != 1 || got[0].Title != "A stable fix" {
		t.Fatalf("stable = %+v", got)
	}
	if got := ForChannel(entries, ChannelBeta); len(got) != 2 {
		t.Fatalf("beta sees everything, got %d", len(got))
	}
	if _, err := Parse("## 2027.1.1 — 2027-01-05\n### [feature] [beta]\n"); err == nil {
		t.Fatal("a [beta] entry without a title must not parse")
	}
}
