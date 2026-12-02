package detection

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestNHSSpanishAndDutchNeedContextAndAValidCheck(t *testing.T) {
	nhs := synthNHS(t)
	spaced := nhs[0:3] + " " + nhs[3:6] + " " + nhs[6:]
	reg := Default()
	if got := reg.Scan("NHS number: "+spaced, DefaultOptions()); got.Count("nhs_number") != 1 || got.Label != Restricted {
		t.Fatalf("nhs = count %d label %s", got.Count("nhs_number"), got.Label.Name)
	}
	bad := nhs[:9] + string(byte('0'+(nhs[9]-'0'+1)%10))
	if reg.Scan("NHS number: "+bad, DefaultOptions()).Count("nhs_number") != 0 {
		t.Fatal("an NHS number with a bad check digit matched")
	}
	if reg.Scan("Order "+spaced, DefaultOptions()).Count("nhs_number") != 0 {
		t.Fatal("an NHS-shaped number without the word NHS matched")
	}

	n := 12345678
	nif := fmt.Sprintf("%08d%c", n, nifLetters[n%23])
	if reg.Scan("DNI: "+nif, DefaultOptions()).Count("es_nif") != 1 {
		t.Fatal("DNI with its letter did not match")
	}
	if reg.Scan("DNI: "+nif[:8]+"A", DefaultOptions()).Count("es_nif") != 0 && nif[8] != 'A' {
		t.Fatal("a DNI with the wrong letter matched")
	}

	var bsn string
	for i := 100000000; i < 100010000; i++ {
		s := fmt.Sprintf("%d", i)
		if BSNValid(s) {
			bsn = s
			break
		}
	}
	if reg.Scan("BSN: "+bsn, DefaultOptions()).Count("nl_bsn") != 1 {
		t.Fatal("BSN did not match")
	}
	if reg.Scan("Ticket "+bsn, DefaultOptions()).Count("nl_bsn") != 0 {
		t.Fatal("a nine-digit number without BSN matched")
	}
}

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

// TestNegativeContextDoesNotReachAcrossAnUnboundedLine is a regression test:
// lineAround used to search from the previous newline to the next one with
// no cap on the distance, so content with no newline nearby -- a minified
// script, a base64 blob, a binary file entirely -- turned "the match's own
// line" into "the rest of the document." A negative-context word hundreds
// of bytes away, sharing nothing with the match but the absence of a line
// break between them, silently zeroed the match's confidence.
func TestNegativeContextDoesNotReachAcrossAnUnboundedLine(t *testing.T) {
	filler := strings.Repeat("x", 200)
	// "test" sits ~200 bytes from the card number on one side, well outside
	// the default 50-byte context window, and the string carries no
	// newline anywhere -- the exact shape that let lineAround run unbounded.
	doc := "test " + filler + " Card on file: 4111 1111 1111 1111 exp 04/29 " + filler

	res := Default().Scan(doc, DefaultOptions())
	if got := res.Count("payment_card"); got != 1 {
		t.Fatalf("payment_card count = %d, want 1 (matches: %+v)", got, res.Matches)
	}
	if c := res.Confidence["payment_card"]; c < ConfChecksum {
		t.Errorf("confidence = %.2f, want >= %.2f -- a negative-context word 200 bytes away on an unbroken line must not reach the match", c, ConfChecksum)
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

// --- Context matching -----------------------------------------------------

// TestInnocentWordsDoNotSuppressDetection is the regression test for the worst
// defect the accuracy corpus turned up.
//
// Negative context was matched as a substring, so "test" was found inside
// "contest", "latest", "greatest", and — on virtually every Indian KYC document
// — "self-attested". A real card number next to any of those was silently
// dropped: no match, no event, no alert, nothing to notice.
func TestInnocentWordsDoNotSuppressDetection(t *testing.T) {
	reg := Default()
	card := luhnCheck("400000955161654")

	for _, surrounding := range []string{
		"Contest winner paid on %s.",
		"Payment of %s cleared on the latest statement.",
		"Copy of %s held, self-attested by the customer.",
		"Greatest single charge this month: %s.",
		"Protest refund issued against %s.",
	} {
		text := fmt.Sprintf(surrounding, card)
		if got := reg.Scan(text, DefaultOptions()).Count("payment_card"); got != 1 {
			t.Errorf("count = %d, want 1 for %q", got, text)
		}
	}
}

// TestGenuineSampleMarkersStillSuppress proves the previous test did not simply
// disable the negative-context rule.
func TestGenuineSampleMarkersStillSuppress(t *testing.T) {
	reg := Default()
	card := luhnCheck("400000955161654")

	for _, surrounding := range []string{
		"%s // sample Visa",
		"Use %s as a test card.",
		"card = %s  # dummy value",
		"Specimen statement showing %s only.",
	} {
		text := fmt.Sprintf(surrounding, card)
		if got := reg.Scan(text, DefaultOptions()).Count("payment_card"); got != 0 {
			t.Errorf("count = %d, want 0 for %q", got, text)
		}
	}
}

// TestNegativeContextDoesNotReachAcrossLines. A documented placeholder governs
// its own line. When it reached fifty characters in every direction, an example
// key in a README suppressed the real credential on the line below it — a false
// negative caused by an unrelated line.
func TestNegativeContextDoesNotReachAcrossLines(t *testing.T) {
	reg := Default()
	text := "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI+K7MDENG+bPxRfiCYEXAMPLEKEY\n" +
		"SERVICE_TOKEN=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk\n"

	if got := reg.Scan(text, DefaultOptions()).Count("jwt"); got != 1 {
		t.Errorf("jwt count = %d, want 1 — a placeholder on the previous line suppressed a real token", got)
	}
}

// TestPublishedExampleKeysAreNotCredentials. AWS's documentation keys end in
// EXAMPLE and are copied into runbooks everywhere; a real key is random, so the
// string cannot occur in one by accident.
func TestPublishedExampleKeysAreNotCredentials(t *testing.T) {
	reg := Default()

	if got := reg.Scan("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", DefaultOptions()).Count("aws_access_key"); got != 0 {
		t.Errorf("count = %d, want 0 for AWS's published example key", got)
	}
	if got := reg.Scan("aws_access_key_id = AKIA686MRZBFFXOIL4CS", DefaultOptions()).Count("aws_access_key"); got != 1 {
		t.Errorf("count = %d, want 1 for a real-shaped key", got)
	}
}

// --- Validators and volume ------------------------------------------------

// TestIMEIsAreNotPaymentCards. IMEIs are fifteen digits and Luhn-valid by
// design. Luhn alone accepts one digit string in ten, so the issuer rules are
// what make the card detector mean anything.
func TestIMEIsAreNotPaymentCards(t *testing.T) {
	reg := Default()
	// Real IMEI structure — a fourteen-digit TAC/serial with a Luhn check digit
	// appended, exactly as a handset carries it. TAC 35 is also JCB's IIN, so
	// only the length rule separates these from a card.
	for _, body := range []string{"35175605152399", "35209408172635", "35329910233401"} {
		imei := luhnCheck(body)
		if !LuhnValid(imei) {
			t.Fatalf("fixture %s is not Luhn-valid, so it does not test anything", imei)
		}
		if len(imei) != 15 {
			t.Fatalf("fixture %s is %d digits, want 15", imei, len(imei))
		}
		if got := reg.Scan("Device IMEI "+imei+" issued to branch.", DefaultOptions()).Count("payment_card"); got != 0 {
			t.Errorf("IMEI %s was reported as a payment card", imei)
		}
	}
}

// TestLogFileOfLongNumbersIsNotAccountData. Lifting a column of unvalidated
// digits over the reporting floor was by a wide margin the largest single source
// of false positives the accuracy corpus found.
func TestLogFileOfLongNumbersIsNotAccountData(t *testing.T) {
	var log strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&log, "req id=%d upstream=%d\n", 7712345600+int64(i)*17, 1739503800000+int64(i)*250)
	}

	res := Default().Scan(log.String(), DefaultOptions())
	if got := res.Count("in_bank_account"); got != 0 {
		t.Errorf("in_bank_account count = %d in a log file, want 0", got)
	}
	if res.Label.Rank > Internal.Rank {
		t.Errorf("a log file was classified %s", res.Label.Name)
	}
}

// TestVolumeDoesNotPromoteUnvalidatedMatches isolates the count bump itself.
//
// The bump says "a list of them, not a mention". That reasoning holds for
// checksum-validated identifiers and collapses for unvalidated ones: a hundred
// ten-digit numbers is a warehouse report.
//
// Measured at a threshold above the structural base, because that is the only
// place the rule is observable — at the default floor an unvalidated match is
// already over the line with or without the bump, so a test run there passes
// whether or not the rule exists.
func TestVolumeDoesNotPromoteUnvalidatedMatches(t *testing.T) {
	opt := DefaultOptions()
	opt.MinConfidence = ConfStructural + 0.05 // above the base, below base+bump

	var waybills strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&waybills, "ORD%d,%d,dispatched\n", 880012340000+int64(i), 7712345600+int64(i)*17)
	}
	if got := Default().Scan(waybills.String(), opt).Count("in_mobile"); got != 0 {
		t.Errorf("in_mobile count = %d — sheer volume promoted unvalidated matches over a "+
			"threshold their own evidence does not reach", got)
	}

	// The same volume of checksum-validated identifiers is promoted, which is
	// what the rule is for.
	var batch strings.Builder
	batch.WriteString("cif,id\n")
	for i := 0; i < 12; i++ {
		batch.WriteString(fmt.Sprintf("CIF%06d,%s\n", 400000+i, synthAadhaar(t, fmt.Sprintf("2%010d", 3456789012+i))))
	}
	if got := Default().Scan(batch.String(), opt).Count("aadhaar"); got != 12 {
		t.Errorf("aadhaar count = %d of 12 — the bump should carry a validated column", got)
	}
}

// TestStructuralDetectorsNeedContext. PAN has no checksum and IFSC has no
// checksum, so their shapes are the whole of the evidence — and both shapes are
// common in product codes and build constants.
func TestStructuralDetectorsNeedContext(t *testing.T) {
	reg := Default()

	if got := reg.Scan("code,description\nABCPE1234F,Steel almirah\n", DefaultOptions()).Count("pan"); got != 0 {
		t.Errorf("pan count = %d for a product code, want 0", got)
	}
	if got := reg.Scan("PAN: ABCPE1234F\n", DefaultOptions()).Count("pan"); got != 1 {
		t.Errorf("pan count = %d for a labelled PAN, want 1", got)
	}

	if got := reg.Scan("SigKeyID = ARTB0KEY001\n", DefaultOptions()).Count("ifsc"); got != 0 {
		t.Errorf("ifsc count = %d for a build constant, want 0", got)
	}
	if got := reg.Scan("IFSC: ARTB0KEY001\n", DefaultOptions()).Count("ifsc"); got != 1 {
		t.Errorf("ifsc count = %d for a labelled IFSC, want 1", got)
	}
}

// TestOverlapTieIsNotDecidedByRegistrationOrder. Two detectors reaching the
// same confidence on the same span used to be separated by the order builtins()
// happens to list them in, which silently reclassified whole columns when it
// changed. The stronger validator wins.
func TestOverlapTieIsNotDecidedByRegistrationOrder(t *testing.T) {
	span := regexp.MustCompile(`\b\d{10}\b`)

	// This is the shape of the real collision. A keyword-only detector that
	// picks up a context term lands on exactly the same confidence as a
	// structural one that does not — 0.30+0.20 against 0.50 — and they claim the
	// same span. The structural detector had better evidence to begin with, so
	// it must win whichever order the two were registered in.
	strong := &pattern{id: "structural", candidate: span, base: ConfStructural}
	weak := &pattern{id: "keyword", candidate: span, base: ConfKeyword, context: []string{"account"}}

	const text = "account 9876543210"

	for _, tc := range []struct {
		name string
		set  []Detector
	}{
		{"structural registered first", []Detector{strong, weak}},
		{"keyword registered first", []Detector{weak, strong}},
	} {
		reg, err := NewRegistry(tc.set...)
		if err != nil {
			t.Fatal(err)
		}
		res := reg.Scan(text, DefaultOptions())
		if len(res.Matches) != 1 {
			t.Fatalf("%s: overlap resolution kept %d matches, want 1", tc.name, len(res.Matches))
		}
		if res.Matches[0].Confidence != ConfStructural {
			t.Fatalf("%s: confidence is %.2f, so the fixture no longer ties and proves nothing",
				tc.name, res.Matches[0].Confidence)
		}
		if res.Matches[0].Detector != "structural" {
			t.Errorf("%s: winner is %q — registration order decided it",
				tc.name, res.Matches[0].Detector)
		}
	}
}

// TestLoneWeakChecksumNeedsCorroboration. Verhoeff accepts one twelve-digit
// string in ten, so an isolated hit with nothing calling it an Aadhaar is more
// likely to be a reference number that got lucky.
func TestLoneWeakChecksumNeedsCorroboration(t *testing.T) {
	reg := Default()
	a := synthAadhaar(t, "29876543210")

	if got := reg.Scan("rrn\n"+a+"\n", DefaultOptions()).Count("aadhaar"); got != 0 {
		t.Errorf("count = %d for one unlabelled twelve-digit number, want 0", got)
	}
	if got := reg.Scan("Aadhaar number: "+a+"\n", DefaultOptions()).Count("aadhaar"); got != 1 {
		t.Errorf("count = %d for a labelled Aadhaar, want 1", got)
	}
	// A column of them is a column, whatever the heading says.
	b := synthAadhaar(t, "35791113151")
	c := synthAadhaar(t, "48622459037")
	if got := reg.Scan("id\n"+a+"\n"+b+"\n"+c+"\n", DefaultOptions()).Count("aadhaar"); got != 3 {
		t.Errorf("count = %d for three of them together, want 3", got)
	}
}

// luhnCheck appends the check digit, so fixtures in this file are built rather
// than pasted.
func luhnCheck(payload string) string {
	sum, alt := 0, true
	for i := len(payload) - 1; i >= 0; i-- {
		d := int(payload[i] - '0')
		if alt {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return payload + string(byte('0'+(10-sum%10)%10))
}

// --- Co-occurrence --------------------------------------------------------

// TestAddressCorroboratesPhoneNumber. A ten-digit number beginning 6-9 is an
// Indian mobile, and it is also an air waybill and a metrics counter. What
// separates them is the company the number keeps: a customer export carries an
// address on every row, a warehouse report carries SKUs.
//
// Before this rule the detector ran at 63% precision on the corpus, every false
// positive of it coming from machine-generated output.
func TestAddressCorroboratesPhoneNumber(t *testing.T) {
	reg := Default()

	var customers strings.Builder
	customers.WriteString("id,name,email,number\n")
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&customers, "C%03d,Person %c,person%c@acme-retail.in,98765432%02d\n",
			i, 'a'+i, 'a'+i, 10+i)
	}
	if got := reg.Scan(customers.String(), DefaultOptions()).Count("in_mobile"); got != 6 {
		t.Errorf("in_mobile count = %d, want 6 — an address on every row is what makes these phone numbers", got)
	}

	var waybills strings.Builder
	waybills.WriteString("order,awb,sku,qty\n")
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&waybills, "ORD%03d,98765432%02d,SKU-%03d,2\n", i, 10+i, i)
	}
	if got := reg.Scan(waybills.String(), DefaultOptions()).Count("in_mobile"); got != 0 {
		t.Errorf("in_mobile count = %d for air waybill numbers, want 0", got)
	}
}

// TestIFSCCorroboratesAccountNumber. An IFSC exists to route a payment to an
// account number, so a long digit string beside one is that account number. The
// documents that carry both -- remittance advices -- print the IFSC label and
// routinely never write the word "account".
func TestIFSCCorroboratesAccountNumber(t *testing.T) {
	reg := Default()

	advice := "NEFT REMITTANCE ADVICE\n\nIFSC code   : BHFC0123456\nCredited to : 50100234567890\n"
	if got := reg.Scan(advice, DefaultOptions()).Count("in_bank_account"); got != 1 {
		t.Errorf("in_bank_account count = %d beside a labelled IFSC, want 1", got)
	}

	// The same digits with no IFSC and no keyword are just digits.
	bare := "Batch reference\n\nCredited to : 50100234567890\n"
	if got := reg.Scan(bare, DefaultOptions()).Count("in_bank_account"); got != 0 {
		t.Errorf("in_bank_account count = %d with nothing establishing it, want 0", got)
	}
}

// TestCorroborationIsNotReciprocal. Each pairing is a claim that finding B
// beside A makes A more likely to be what it looks like, and the claim has to
// hold in the direction it is written. A phone number beside an address says
// nothing new about the address, so email must not inherit in_mobile's
// evidence requirement by the back door.
func TestCorroborationIsNotReciprocal(t *testing.T) {
	reg := Default()

	// An address entirely on its own, with no phone number and no keyword.
	if got := reg.Scan("Write to priya.sharma@acme-retail.in before Friday.\n", DefaultOptions()).Count("email"); got != 1 {
		t.Errorf("email count = %d, want 1 — email stands on its own shape", got)
	}
}

// TestOnlyEstablishedMatchesCorroborate. A match we have already decided is not
// real must not be evidence that something else is. An IFSC-shaped build
// constant does not turn a version number into an account number.
func TestOnlyEstablishedMatchesCorroborate(t *testing.T) {
	// ARTB0KEY001 is IFSC-shaped and is dropped for want of context; the long
	// number beside it must go with it.
	src := "const (\n\tSigKeyID = \"ARTB0KEY001\"\n\tBuildNo  = 20260214093255\n)\n"

	res := Default().Scan(src, DefaultOptions())
	if got := res.Count("ifsc"); got != 0 {
		t.Fatalf("ifsc count = %d — the fixture no longer tests what it claims", got)
	}
	if got := res.Count("in_bank_account"); got != 0 {
		t.Errorf("in_bank_account count = %d — a match that was itself rejected acted as corroboration", got)
	}
}

// TestWrittenCountryCodeStandsAlone. Nobody puts +91 in front of a consignment
// number, so the prefix is proof by itself — but only when it is written as one.
// Twelve bare digits that happen to begin 91 is a counter, and accepting those
// put every metric in a Prometheus dump back in.
func TestWrittenCountryCodeStandsAlone(t *testing.T) {
	reg := Default()

	for _, written := range []string{"+919876543210", "+91 9876543210", "91-9876543210"} {
		if got := reg.Scan("Reach them on "+written+" any weekday.\n", DefaultOptions()).Count("in_mobile"); got != 1 {
			t.Errorf("in_mobile count = %d for %q, want 1", got, written)
		}
	}

	metrics := "pg_stat_database_tup_returned{datname=\"dlp\"} 918273645000\n" +
		"pg_stat_database_tup_fetched{datname=\"dlp\"} 918273645017\n"
	if got := reg.Scan(metrics, DefaultOptions()).Count("in_mobile"); got != 0 {
		t.Errorf("in_mobile count = %d for counters beginning 91, want 0", got)
	}
}

// TestCorroborationDoesNotReachAcrossADocument. The window is the same fifty
// characters positive context terms use, because a corroborating match is
// positive context supplied by another detector instead of by a word. One
// address at the top of a file must not vouch for every number below it.
func TestCorroborationDoesNotReachAcrossADocument(t *testing.T) {
	var b strings.Builder
	b.WriteString("Report owner: ops@acme-retail.in\n\n")
	b.WriteString(strings.Repeat("filler line with nothing of interest on it\n", 4))
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, "ORD%03d,98765432%02d\n", i, 10+i)
	}

	if got := Default().Scan(b.String(), DefaultOptions()).Count("in_mobile"); got != 0 {
		t.Errorf("in_mobile count = %d — an address four lines up corroborated numbers it has nothing to do with", got)
	}
}

// Text a person types into an AI assistant or a web form is authored by the
// person the policy is about. "Can you test whether this card works" or
// "for example, my card is" is how people talk, and treating either as a
// fixtures marker let a real number through. IgnoreNegativeContext switches
// the test-data rule off for such text; file scans keep it.
func TestIgnoreNegativeContextKeepsAMatchATestWordWouldHide(t *testing.T) {
	for _, line := range []string{
		"can you test whether card 4111 1111 1111 1111 is valid",
		"for example my card is 4111 1111 1111 1111",
		"card 4111 1111 1111 1111 lorem ipsum dolor sit amet",
	} {
		if got := Default().Scan(line, DefaultOptions()).Count("payment_card"); got != 0 {
			t.Errorf("default options found %d cards in %q; the test-data rule should still apply to files", got, line)
		}
		opt := DefaultOptions()
		opt.IgnoreNegativeContext = true
		if got := Default().Scan(line, opt).Count("payment_card"); got != 1 {
			t.Errorf("IgnoreNegativeContext: payment_card count = %d in %q, want 1", got, line)
		}
	}
}

// A real export labels a column once, at the top: "pan" heads a column of a
// thousand rows, and only the first few sat inside the context window. A
// header cell is context for the column beneath it, whatever the distance.
func TestAColumnHeaderIsContextForTheWholeColumn(t *testing.T) {
	reg := Default()
	var b strings.Builder
	b.WriteString("customer_name,registered_address_line_one,city,pan\n")
	pans := []string{"ABCPS1230K", "ABCPS1231K", "ABCPS1232K", "ABCPS1233K", "ABCPS1234K", "ABCPS1235K"}
	for i, p := range pans {
		fmt.Fprintf(&b, "Customer %d,Flat %d Sunrise Apartments Near Station Road,Pune,%s\n", i, i, p)
	}
	if got := reg.Scan(b.String(), DefaultOptions()).Count("pan"); got != len(pans) {
		t.Errorf("pan count = %d in a column headed pan, want %d", got, len(pans))
	}

	// Tab-separated, as a spreadsheet is extracted (internal/extract).
	tsv := strings.ReplaceAll(b.String(), ",", "\t")
	if got := reg.Scan(tsv, DefaultOptions()).Count("pan"); got != len(pans) {
		t.Errorf("pan count = %d in a tab-separated column headed pan, want %d", got, len(pans))
	}
}

// The header gives context to its own column only: a PAN-shaped product
// code under "sku" is still not a PAN because another column is called pan.
func TestAColumnHeaderDoesNotLendContextToOtherColumns(t *testing.T) {
	text := "sku,description,pan_on_file\n" +
		"ABCPE1234F,Steel almirah with long description text here,no\n" +
		"ABCPE1235F,Teak dining table with long description text here,no\n"
	if got := Default().Scan(text, DefaultOptions()).Count("pan"); got != 0 {
		t.Errorf("pan count = %d for PAN-shaped codes under sku, want 0", got)
	}
}
