package policy

import "testing"

func printIn(printer string, virtual bool, pages, today int) Input {
	return Input{Channel: Print, Operation: "print_job", User: "priya@bank.example",
		Print: PrintFacts{Printer: printer, Virtual: virtual, Pages: pages, PagesToday: today}}
}

func TestPrintSelector(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name string
		sel  PrintSel
		in   Input
		want bool
	}{
		{"named printer", PrintSel{Printers: []string{"Finance-*"}}, printIn("finance-floor2", false, 1, 1), true},
		{"other printer", PrintSel{Printers: []string{"Finance-*"}}, printIn("HR-1", false, 1, 1), false},
		{"inner wildcard", PrintSel{Printers: []string{"*pdf*"}}, printIn("Microsoft Print to PDF", true, 1, 1), true},
		{"virtual", PrintSel{Virtual: &yes}, printIn("Microsoft Print to PDF", true, 3, 3), true},
		{"paper is not virtual", PrintSel{Virtual: &yes}, printIn("HP-1", false, 3, 3), false},
		{"paper", PrintSel{Virtual: &no}, printIn("HP-1", false, 3, 3), true},
		{"big job", PrintSel{MinPages: 50}, printIn("HP-1", false, 60, 60), true},
		{"small job", PrintSel{MinPages: 50}, printIn("HP-1", false, 10, 400), false},
		{"uncounted job is not big", PrintSel{MinPages: 50}, printIn("HP-1", false, 0, 0), false},
		{"daily quota reached", PrintSel{MinPagesToday: 100}, printIn("HP-1", false, 5, 101), true},
		{"daily quota not reached", PrintSel{MinPagesToday: 100}, printIn("HP-1", false, 5, 40), false},
		{"both must hold", PrintSel{Printers: []string{"HP-1"}, MinPages: 10}, printIn("HP-1", false, 5, 5), false},
		{"off the print channel", PrintSel{Printers: []string{"*"}}, Input{Channel: USB, Print: PrintFacts{Printer: "x"}}, false},
		{"empty selector", PrintSel{}, printIn("HP-1", false, 5, 5), false},
	} {
		if got := (Condition{Print: &c.sel}).eval(c.in); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// An allow list is a block on not{print: printers}; a watermark rides on
// any matching policy, whichever decided.
func TestPrinterAllowListAndWatermark(t *testing.T) {
	b := &Bundle{DefaultVerdict: Allow, Policies: []Policy{
		{ID: "only-approved", Version: 1, Enabled: true, Order: 1,
			Match: Condition{All: []Condition{
				{Channel: []Channel{Print}},
				{Not: &Condition{Print: &PrintSel{Printers: []string{"Corp-*"}}}},
			}},
			Action: Action{Verdict: Block}},
		{ID: "mark", Version: 1, Enabled: true, Order: 2,
			Match:  Condition{Channel: []Channel{Print}},
			Action: Action{Verdict: Log, Watermark: true}},
	}}
	d := Evaluate(b, printIn("Home-Inkjet", false, 2, 2))
	if d.Verdict != Block || d.PolicyID != "only-approved" || !d.Watermark {
		t.Fatalf("unapproved printer: %+v", d)
	}
	d = Evaluate(b, printIn("corp-floor1", false, 2, 2))
	if d.Verdict != Log || !d.Watermark {
		t.Fatalf("approved printer: %+v", d)
	}
}

// A simulated policy shows nothing, so it draws no watermark; notify and
// enforce keep it.
func TestASimulatedWatermarkIsNotDrawn(t *testing.T) {
	p := Policy{Name: "mark", Action: Action{Verdict: Log, Watermark: true}}
	if ApplyStage(p, StageSimulate).Action.Watermark {
		t.Error("simulate kept the watermark")
	}
	if !ApplyStage(p, StageNotify).Action.Watermark || !ApplyStage(p, StageEnforce).Action.Watermark {
		t.Error("notify or enforce lost the watermark")
	}
}

func TestPrintFactsChangeTheCacheKey(t *testing.T) {
	a := printIn("HP-1", false, 5, 5)
	for _, b := range []Input{printIn("HP-2", false, 5, 5), printIn("HP-1", true, 5, 5),
		printIn("HP-1", false, 6, 5), printIn("HP-1", false, 5, 500)} {
		if a.CacheFingerprint() == b.CacheFingerprint() {
			t.Errorf("%+v and %+v share a key", a.Print, b.Print)
		}
	}
}

// A Bluetooth device rule is a rule on the bluetooth channel, now that the
// agent sees it.
func TestABluetoothDeviceRuleBlocksTheChannel(t *testing.T) {
	doc, err := DeviceRule{Match: DeviceMatch{Kind: DeviceMatchClass, Class: DeviceClassBluetooth},
		Action: DeviceBlock}.Compile("no bluetooth")
	if err != nil {
		t.Fatal(err)
	}
	b := &Bundle{DefaultVerdict: Allow, Policies: []Policy{{ID: "bt", Enabled: true, Match: doc.Match, Action: doc.Action}}}
	if d := Evaluate(b, Input{Channel: Bluetooth, Operation: "send"}); d.Verdict != Block {
		t.Fatalf("bluetooth: %s", d.Verdict)
	}
	if d := Evaluate(b, Input{Channel: USB, Operation: "write", Destination: Destination{Kind: "removable"}}); d.Verdict != Allow {
		t.Fatalf("usb caught by a bluetooth rule: %s", d.Verdict)
	}
}

func TestAPrintSelectorReachesOnlyPrint(t *testing.T) {
	b := &Bundle{Policies: []Policy{{Enabled: true,
		Match:  Condition{Print: &PrintSel{MinPages: 10}},
		Action: Action{Verdict: Block, FailClosed: true}}}}
	if !FailClosedPossible(b, "print") || FailClosedPossible(b, "usb") {
		t.Fatal("a print selector's reach")
	}
}
