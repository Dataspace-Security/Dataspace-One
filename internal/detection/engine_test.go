package detection

import (
	"strings"
	"testing"
)

func TestScanFindsAadhaarWithContext(t *testing.T) {
	n := synthAadhaar(t, "23456789012")
	spaced := n[0:4] + " " + n[4:8] + " " + n[8:12]

	res := Default().Scan("Aadhaar Number: "+spaced, DefaultOptions())

	if got := res.Count("aadhaar"); got != 1 {
		t.Fatalf("aadhaar count = %d, want 1 (matches: %+v)", got, res.Matches)
	}
	if res.Label != Restricted {
		t.Errorf("label = %v, want RESTRICTED", res.Label.Name)
	}
	if c := res.Confidence["aadhaar"]; c < 0.9 {
		t.Errorf("confidence = %.2f, want >= 0.9 with a positive context term", c)
	}
	if red := res.Matches[0].Redacted; strings.Contains(red, n[:8]) {
		t.Errorf("redacted evidence %q leaks the identifier", red)
	}
}

func TestScanRejectsInvalidChecksum(t *testing.T) {
	n := synthAadhaar(t, "23456789012")
	// Flip the last digit: Verhoeff detects every single-digit error, so this
	// is guaranteed to be an invalid number.
	bad := n[:11] + string(byte('0'+(n[11]-'0'+1)%10))

	res := Default().Scan("Reference: "+bad, DefaultOptions())
	if got := res.Count("aadhaar"); got != 0 {
		t.Errorf("aadhaar count = %d, want 0 — the checksum should have rejected it", got)
	}
}

func TestSampleDataIsDeprioritised(t *testing.T) {
	n := synthAadhaar(t, "23456789012")

	real := Default().Scan("Aadhaar Number: "+n, DefaultOptions())
	fixture := Default().Scan("Sample Aadhaar Number for testing: "+n, DefaultOptions())

	if fixture.Confidence["aadhaar"] >= real.Confidence["aadhaar"] {
		t.Errorf("sample data scored %.2f, real data %.2f — negative context is not applied",
			fixture.Confidence["aadhaar"], real.Confidence["aadhaar"])
	}
}

func TestScanFindsPaymentCard(t *testing.T) {
	res := Default().Scan("Card on file: 4111 1111 1111 1111 exp 04/29", DefaultOptions())

	if got := res.Count("payment_card"); got != 1 {
		t.Fatalf("payment_card count = %d, want 1 (matches: %+v)", got, res.Matches)
	}
	if res.Label != Restricted {
		t.Errorf("label = %v, want RESTRICTED", res.Label.Name)
	}
}

func TestBareDigitsDoNotAlert(t *testing.T) {
	// An invoice number is not a bank account. The bank-account detector has no
	// checksum to lean on, so without a keyword nearby it must stay below the
	// confidence floor rather than generating an alert.
	res := Default().Scan("Invoice 9876543210123 dated 09-09-2026", DefaultOptions())

	if got := res.Count("in_bank_account"); got != 0 {
		t.Errorf("in_bank_account count = %d, want 0 for an unqualified number", got)
	}
	if res.Label != Internal {
		t.Errorf("label = %v, want INTERNAL", res.Label.Name)
	}
}

func TestVolumeOfContactDataRaisesLabel(t *testing.T) {
	// Deliberately not an example.com address: the negative-context rule treats
	// "example" as sample data and demotes it, which is correct behaviour and
	// makes example.com useless as a fixture domain.
	var b strings.Builder
	for i := 0; i < 6; i++ {
		b.WriteString("person")
		b.WriteByte(byte('a' + i))
		b.WriteString("@acme-retail.in\n")
	}
	res := Default().Scan(b.String(), DefaultOptions())

	if res.Label != Confidential {
		t.Errorf("label = %v, want CONFIDENTIAL for a list of contacts", res.Label.Name)
	}
}

func TestScanTruncatesLargeInput(t *testing.T) {
	opt := DefaultOptions()
	opt.MaxBytes = 100

	res := Default().Scan(strings.Repeat("a", 500), opt)
	if !res.Truncated {
		t.Error("Truncated = false, want true when input exceeds MaxBytes")
	}
}

func TestRegistryRejectsDuplicateIDs(t *testing.T) {
	d := &pattern{id: "dup"}
	if _, err := NewRegistry(d, d); err == nil {
		t.Error("NewRegistry accepted duplicate detector ids")
	}
}
