package edm_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/edm"
)

func newSalt(t *testing.T) []byte {
	t.Helper()
	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	return salt
}

// customers builds an index over a small synthetic customer list and returns it
// with the rows, so a test can assert on data it knows.
func customers(t *testing.T, rows int) (edm.Index, [][]string) {
	t.Helper()

	fields := []string{"name", "email", "mobile", "account"}
	b, err := edm.NewBuilder("customers", fields, rows, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}

	records := make([][]string, 0, rows)
	for i := 0; i < rows; i++ {
		row := []string{
			fmt.Sprintf("Priya Sharma %d", i),
			fmt.Sprintf("priya.sharma%d@acme-retail.in", i),
			fmt.Sprintf("98765%05d", i),
			fmt.Sprintf("5010023456%04d", i),
		}
		records = append(records, row)
		b.AddRow(row)
	}
	return b.Build(), records
}

// --- The privacy property -------------------------------------------------

// TestTheIndexDoesNotContainTheData is the property everything else rests on.
//
// A tenant's customer list is the most valuable thing they could hand us, and
// the index is distributed to laptops. If any value survives into the artefact,
// the feature is a breach waiting for one stolen device.
func TestTheIndexDoesNotContainTheData(t *testing.T) {
	ix, records := customers(t, 500)

	for _, row := range records[:20] {
		for _, value := range row {
			if bytes.Contains(ix.Bits, []byte(value)) {
				t.Fatalf("the raw value %q is present in the index", value)
			}
			if n := edm.Normalise(value); bytes.Contains(ix.Bits, []byte(n)) {
				t.Fatalf("the normalised value %q is present in the index", n)
			}
		}
	}

	// Nor anything else readable. A filter is bits; a long run of printable
	// ASCII in it would mean something was stored rather than hashed.
	run := 0
	for _, b := range ix.Bits {
		if b >= 0x20 && b < 0x7f {
			if run++; run > 24 {
				t.Fatalf("the index contains a %d-byte run of printable bytes", run)
			}
			continue
		}
		run = 0
	}
}

// TestADifferentSaltMatchesNothing. The salt is what makes an index stolen from
// one tenant useless against another's data, and what makes a rebuilt index
// incomparable with an old one.
func TestADifferentSaltMatchesNothing(t *testing.T) {
	const value = "priya.sharma@acme-retail.in"
	saltA, saltB := newSalt(t), newSalt(t)

	build := func(salt []byte) edm.Index {
		b, err := edm.NewBuilder("customers", []string{"email"}, 10, salt)
		if err != nil {
			t.Fatal(err)
		}
		b.AddRow([]string{value})
		return b.Build()
	}

	indexA, indexB := build(saltA), build(saltB)

	if !indexA.Contains(edm.Normalise(value)) {
		t.Fatal("the index does not contain its own value; the fixture is broken")
	}

	// The *same* value under two salts. Comparing two indexes holding different
	// values would pass whether or not the salt was used at all, which is what
	// the first version of this test did.
	if bytes.Equal(indexA.Bits, indexB.Bits) {
		t.Fatal("two salts produced identical filters for the same value; the salt is not mixed in")
	}

	// And the decisive check: A's bits, probed with B's salt, must not match.
	crossed := indexA
	crossed.Salt = saltB
	if crossed.Contains(edm.Normalise(value)) {
		t.Error("a value indexed under one salt was found using another")
	}
}

func TestSaltMustBeTheRightSize(t *testing.T) {
	if _, err := edm.NewBuilder("customers", []string{"email"}, 10, []byte("short")); err == nil {
		t.Error("NewBuilder accepted a five-byte salt")
	}
}

// --- Matching -------------------------------------------------------------

// TestARecordIsFoundWhenItsFieldsTravelTogether. This is the case the feature
// exists for: an export of the tenant's own customers.
func TestARecordIsFoundWhenItsFieldsTravelTogether(t *testing.T) {
	ix, records := customers(t, 500)

	var export strings.Builder
	export.WriteString("name,email,mobile,account\n")
	for _, row := range records[:25] {
		fmt.Fprintf(&export, "%s,%s,%s,%s\n", row[0], row[1], row[2], row[3])
	}

	got := ix.Scan(export.String(), edm.DefaultMatchOptions())
	if !got.Matched {
		t.Fatalf("a 25-row export of the indexed dataset did not match: %+v", got)
	}
	if got.Records != 25 {
		t.Errorf("records = %d, want 25", got.Records)
	}
}

// TestOneValueOnItsOwnIsNotARecord is what keeps the false-positive rate down.
//
// A single token is what a Bloom filter gets wrong, and it is also what a shared
// value looks like: a city, a common surname, a bank's own name. The combination
// is what carries the information.
func TestOneValueOnItsOwnIsNotARecord(t *testing.T) {
	ix, records := customers(t, 500)

	only := "Please contact " + records[0][0] + " about the Q3 review.\n"
	if got := ix.Scan(only, edm.DefaultMatchOptions()); got.Matched {
		t.Errorf("a single indexed value in prose matched as a record: %+v", got)
	}

	// Two of the same customer's fields on one line is a different matter.
	both := "Contact " + records[0][0] + " on " + records[0][2] + ".\n"
	if got := ix.Scan(both, edm.DefaultMatchOptions()); !got.Matched {
		t.Errorf("two fields of one record on one line did not match: %+v", got)
	}
}

// TestFieldsScatteredAcrossADocumentAreNotARecord. Scanning a document as a bag
// of tokens would count a name on page one and an account number on page forty
// as a match, which is how exact matching gets a reputation for firing on
// nothing.
//
// Tries several independently-salted indexes rather than one, and tolerates a
// single alert among them, the same reasoning
// TestExactMatchingBeatsPatternsOnTheResidual's own comment gives in detail:
// customers(t, 500) builds a fresh Bloom filter with a real random salt every
// call, and a two-field coincidence between an unrelated name and account
// number is a measured, non-zero property of that filter, not a hypothetical
// one -- 300 independent trials against this exact document produced 1
// false-positive match (0.33%), matching the sibling test's own independently
// measured rate for the same underlying mechanism. A real regression (say,
// DefaultMinFields silently dropped to one, or the "forty lines apart" gap no
// longer disqualifying a co-occurrence) alerts on most trials, not one in
// three hundred, and the two-failure threshold below would catch that while a
// single unlucky salt does not fail the build.
func TestFieldsScatteredAcrossADocumentAreNotARecord(t *testing.T) {
	const trials = 8
	var falseAlerts int
	for trial := 0; trial < trials; trial++ {
		ix, records := customers(t, 500)

		var doc strings.Builder
		doc.WriteString("Meeting notes\n\n")
		doc.WriteString("Attendee: " + records[0][0] + "\n")
		doc.WriteString(strings.Repeat("Discussion of the quarterly numbers.\n", 40))
		doc.WriteString("Reference account " + records[3][3] + "\n")

		if got := ix.Scan(doc.String(), edm.DefaultMatchOptions()); got.Matched {
			falseAlerts++
		}
	}
	if falseAlerts > 1 {
		t.Errorf("two values from different records, forty lines apart, matched in %d/%d "+
			"independently-salted trials -- a systematic false-positive rate, not one coincidence",
			falseAlerts, trials)
	}
}

// TestUnrelatedDocumentsDoNotMatch measures the thing the whole design is for.
//
// The bare token false-positive rate of a Bloom filter is a tuning parameter;
// what a customer experiences is whether ordinary files alert. This runs a
// corpus of ordinary business text past an index of five thousand customers and
// requires none of it to come back as a record.
func TestUnrelatedDocumentsDoNotMatch(t *testing.T) {
	ix, _ := customers(t, 5000)

	documents := []string{
		"FULFILMENT REPORT\norder_ref,awb,sku,qty\nORD880012340000,7712345600,SKU-1200,2\n",
		"# Release 2.14.0\n- #48291 Policy simulation double-counted events\n- #48307 Agent spool refused new events\n",
		"pg_stat_database_tup_returned{datname=\"dlp\"} 918273645000\npg_stat_database_blks_hit{datname=\"dlp\"} 764523891\n",
		"TAX INVOICE\nSupplier: Anand Enterprises Pvt Ltd\nManaged print services 998313 1 45000.00\n",
		"Dear Sir,\nPlease find attached the quarterly compliance summary for review.\nRegards,\nOperations\n",
		"const CommitSHA = \"4f2a9c1e8b7d0356af914c2e7b8d05a3f1c69e42\"\nconst Channel = \"STABLE0RELEASE\"\n",
		"DEVICE INVENTORY\nasset,imei,model\nFLD-001,351756051523999,Handheld POS A2\n",
		"Distribution list — regional managers\nOperations Mumbai\nOperations Pune\nOperations Chennai\n",
	}

	for _, doc := range documents {
		if got := ix.Scan(doc, edm.DefaultMatchOptions()); got.Matched {
			t.Errorf("an ordinary document matched %d record(s):\n%s", got.Records, doc)
		}
	}
}

// TestNormalisationSurvivesFormatting. The same identifier is written a dozen
// ways between a CRM export and a spreadsheet a branch manager built; an index
// built with different rules from the matcher silently matches nothing.
func TestNormalisationSurvivesFormatting(t *testing.T) {
	fields := []string{"name", "mobile"}
	b, err := edm.NewBuilder("customers", fields, 10, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddRow([]string{"Priya Sharma", "9876543210"})
	ix := b.Build()

	for _, line := range []string{
		"Priya Sharma,9876543210",
		"PRIYA SHARMA | 9876 543210",
		"  priya  sharma ;  +91-9876543210  ",
		"\"Priya Sharma\",\"98765-43210\"",
	} {
		if got := ix.Scan(line+"\n", edm.DefaultMatchOptions()); !got.Matched {
			t.Errorf("formatting defeated the match: %q", line)
		}
	}
}

// TestShortValuesAreNotIndexed. "Mr", "IN", and a two-digit house number are in
// every document ever written; indexing them would match every file on the
// endpoint.
func TestShortValuesAreNotIndexed(t *testing.T) {
	b, err := edm.NewBuilder("customers", []string{"title", "state", "name"}, 10, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddRow([]string{"Mr", "MH", "Priya Sharma"})
	ix := b.Build()

	if ix.Contains(edm.Normalise("Mr")) {
		t.Error("a two-character value was indexed")
	}
	if ix.Contains(edm.Normalise("MH")) {
		t.Error("a two-character value was indexed")
	}
	if !ix.Contains(edm.Normalise("Priya Sharma")) {
		t.Error("a real field value was not indexed")
	}
}

// --- Bounds ---------------------------------------------------------------

// TestOversizedDatasetIsRefusedAtBuildTime, not silently truncated. A Bloom
// filter cannot be resized without the original tokens, and we discard those by
// design -- so an over-full filter is a permanent, invisible accuracy problem.
func TestOversizedDatasetIsRefusedAtBuildTime(t *testing.T) {
	_, err := edm.NewBuilder("huge", []string{"a", "b", "c", "d"}, 50_000_000, newSalt(t))
	if err == nil {
		t.Fatal("a fifty-million-row dataset was accepted")
	}
	if !strings.Contains(err.Error(), "limit") {
		t.Errorf("err = %v, want it to name the limit so an admin knows what to do", err)
	}
}

func TestIndexStaysInsideItsSizeLimit(t *testing.T) {
	ix, _ := customers(t, 5000)
	if len(ix.Bits) > edm.MaxIndexBytes {
		t.Errorf("index is %d bytes, over the %d limit", len(ix.Bits), edm.MaxIndexBytes)
	}
}

// TestAVeryLongLineDoesNotStallTheScan. A minified JavaScript bundle is one
// enormous line, and this runs in the path of a file being written.
func TestAVeryLongLineDoesNotStallTheScan(t *testing.T) {
	ix, _ := customers(t, 500)
	huge := strings.Repeat("abcdefgh1234 ", 200_000) // ~2.6 MB, one line

	got := ix.Scan(huge, edm.DefaultMatchOptions())
	if got.Matched {
		t.Errorf("a line of filler matched: %+v", got)
	}
}

func TestEmptyIndexMatchesNothing(t *testing.T) {
	var ix edm.Index
	if got := ix.Scan("Priya Sharma,9876543210\n", edm.DefaultMatchOptions()); got.Matched {
		t.Error("a zero-value index matched")
	}
}

// --- Record-linked matching ------------------------------------------------

// linkedCustomers builds a small index the way an upload does today.
func linkedCustomers(t *testing.T) edm.Index {
	t.Helper()
	b, err := edm.NewBuilder("customers", []string{"name", "pan", "email"}, 3, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddRow([]string{"Ravi Kumar", "ABCPE1234F", "ravi@acme.in"})
	b.AddRow([]string{"Neha Shah", "BCDPS5678K", "neha@acme.in"})
	b.AddRow([]string{"Asha Rao", "CDEPR9012L", "asha@acme.in"})
	return b.Build()
}

// Two values from the same record on one line is a customer. One customer's
// name beside another customer's PAN is two coincidences, and with columns
// like city or first name it is every second line of ordinary text -- the
// false positive record-level matching promised not to make.
func TestALinkedIndexMatchesOnlyValuesFromTheSameRecord(t *testing.T) {
	ix := linkedCustomers(t)
	if !ix.Linked {
		t.Fatal("a small dataset built with no size pressure is not linked")
	}
	for text, want := range map[string]bool{
		"Ravi Kumar, ABCPE1234F":          true,
		"ravi@acme.in paid; Ravi Kumar":   true,
		"Ravi Kumar, BCDPS5678K":          false, // Ravi's name, Neha's PAN
		"Neha Shah wrote to ravi@acme.in": false,
		"ABCPE1234F and BCDPS5678K":       false,
	} {
		if got := ix.Scan(text, edm.DefaultMatchOptions()).Matched; got != want {
			t.Errorf("%q: matched = %v, want %v", text, got, want)
		}
	}
}

// With min_fields 3, every pair among the three must come from one record.
func TestALinkedIndexNeedsEveryValueFromOneRecord(t *testing.T) {
	ix := linkedCustomers(t)
	opt := edm.DefaultMatchOptions()
	opt.MinFields = 3
	if !ix.Scan("Ravi Kumar ABCPE1234F ravi@acme.in", opt).Matched {
		t.Error("all three of Ravi's values did not match at min_fields 3")
	}
	if ix.Scan("Ravi Kumar ABCPE1234F neha@acme.in", opt).Matched {
		t.Error("two of Ravi's values and Neha's email matched at min_fields 3")
	}
}

// An agent that predates linking reads the same index without the flag. The
// value tokens are all still there, so it keeps matching what it always did.
func TestAnAgentThatIgnoresLinkingStillMatchesARecord(t *testing.T) {
	ix := linkedCustomers(t)
	old := ix
	old.Linked = false
	if !old.Scan("Ravi Kumar, ABCPE1234F", edm.DefaultMatchOptions()).Matched {
		t.Error("an unlinked read of a linked index lost a same-record match")
	}
}

// A dataset too wide or too large for pair tokens to fit still builds, unlinked,
// and says so -- a refused upload would be worse than the old matching, and a
// silent downgrade would be the bug this replaces.
func TestADatasetTooLargeToLinkStillBuildsAndSaysSo(t *testing.T) {
	fields := make([]string, 16)
	for i := range fields {
		fields[i] = fmt.Sprintf("col%d", i)
	}
	b, err := edm.NewBuilder("wide", fields, 60_000, newSalt(t))
	if err != nil {
		t.Fatalf("a dataset that fits unlinked was refused: %v", err)
	}
	if b.Build().Linked {
		t.Error("a 16-column, 60,000-row dataset claims to be linked inside the size limit")
	}
	if got := len(b.Build().Bits); got > edm.MaxIndexBytes {
		t.Errorf("index is %d bytes, over the %d limit", got, edm.MaxIndexBytes)
	}
}
