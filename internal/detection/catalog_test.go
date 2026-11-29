package detection

import (
	"strings"
	"testing"
)

// Every built-in detector has console copy, and every sample is masked by the
// detector's own redaction.
func TestCatalogueCoversTheBuiltIns(t *testing.T) {
	ids := Default().IDs()
	for _, info := range Catalogue(ids) {
		if info.Description == "" || info.Validation == "" || info.Region == "" || info.Passed == "" {
			t.Errorf("%s: incomplete catalogue entry %+v", info.ID, info)
		}
		visible := 0
		for _, r := range info.Sample {
			if r != 'X' && r != ' ' && r != '-' {
				visible++
			}
		}
		if visible > MaxVisibleMaskedChars {
			t.Errorf("%s: sample %q shows %d characters", info.ID, info.Sample, visible)
		}
	}
	if s := Catalogue([]string{"aadhaar"})[0].Sample; !strings.HasPrefix(s, "XXXXXXXX") || len(s) != 12 {
		t.Errorf("aadhaar sample = %q", s)
	}
}

// Without leaves the named detectors out and nothing else.
func TestWithoutDropsOnlyTheNamedDetectors(t *testing.T) {
	def := Default()
	reg := def.Without("in_mobile", "no_such_detector")
	if _, ok := reg.Get("in_mobile"); ok {
		t.Fatal("in_mobile still in the registry")
	}
	if len(reg.IDs()) != len(def.IDs())-1 {
		t.Fatalf("ids = %d, want %d", len(reg.IDs()), len(def.IDs())-1)
	}
	if _, ok := def.Get("in_mobile"); !ok {
		t.Fatal("Without changed the registry it was called on")
	}
	if def.Without("no_such_detector") != def {
		t.Fatal("an unknown id should return the same registry")
	}
	text := "Customer contact phone: 9876543210"
	if def.Scan(text, DefaultOptions()).Count("in_mobile") != 1 {
		t.Fatal("default registry should find the mobile number")
	}
	if reg.Scan(text, DefaultOptions()).Count("in_mobile") != 0 {
		t.Fatal("a switched-off detector still matched")
	}
}

// The tester reports what counted and names a card number that fails Luhn.
func TestTestNamesTheFailedChecksum(t *testing.T) {
	c, _ := VerhoeffCheckDigit("23456789012")
	aadhaar := "2345 6789 012" + string(c)
	text := "Aadhaar: " + aadhaar + "\nCard on file: 4111 1111 1111 1112\nPAN: ABCPK1234F"
	found, res := Default().Test(text, DefaultOptions())
	var gotAadhaar, gotCard, gotPAN bool
	for _, f := range found {
		span := text[f.Start:f.End]
		switch {
		case f.Detector == "aadhaar" && f.Counted && span == aadhaar:
			gotAadhaar = true
		case f.Detector == "payment_card" && !f.Counted && strings.Contains(f.Reason, "Luhn"):
			gotCard = true
		case f.Detector == "pan" && f.Counted:
			gotPAN = true
		}
	}
	if !gotAadhaar || !gotCard || !gotPAN {
		t.Fatalf("findings = %+v (aadhaar %v, card %v, pan %v)", found, gotAadhaar, gotCard, gotPAN)
	}
	if res.Count("payment_card") != 0 {
		t.Fatal("the Luhn-failed card was counted")
	}
	// The refused card is reported once, not again as a refused Aadhaar.
	n := 0
	for _, f := range found {
		if !f.Counted {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("refused findings = %d, want 1: %+v", n, found)
	}
}
