package compliance

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// extractPDFText pulls every literal string (...) out of a generated PDF's
// content streams, unescaped, concatenated in document order -- enough to
// assert on what a reader would actually see without needing a real PDF
// rendering library in the test suite.
func extractPDFText(t *testing.T, doc []byte) string {
	t.Helper()
	re := regexp.MustCompile(`\(((?:[^()\\]|\\.)*)\)\s*Tj`)
	matches := re.FindAllSubmatch(doc, -1)
	var out strings.Builder
	for _, m := range matches {
		s := string(m[1])
		s = strings.ReplaceAll(s, `\(`, `(`)
		s = strings.ReplaceAll(s, `\)`, `)`)
		s = strings.ReplaceAll(s, `\\`, `\`)
		out.WriteString(s)
		out.WriteString("\n")
	}
	return out.String()
}

// assertWellFormedPDF checks the structural invariants a conforming reader
// relies on: the header, the trailer naming the catalog, and -- the one most
// likely to silently rot as this file is edited -- that every offset the xref
// table records actually points at the "N 0 obj" it claims to.
func assertWellFormedPDF(t *testing.T, doc []byte) {
	t.Helper()

	if !bytes.HasPrefix(doc, []byte("%PDF-1.4")) {
		t.Fatalf("missing PDF header: %q", doc[:min(20, len(doc))])
	}
	if !bytes.Contains(doc, []byte("%%EOF")) {
		t.Fatal("missing the end-of-file trailer marker")
	}
	if !bytes.Contains(doc, []byte("/Root 1 0 R")) {
		t.Fatal("trailer does not name the catalog object")
	}

	xrefIdx := bytes.LastIndex(doc, []byte("\nxref\n"))
	if xrefIdx < 0 {
		t.Fatal("no xref table found")
	}
	section := string(doc[xrefIdx+len("\nxref\n"):])
	lines := strings.Split(section, "\n")
	if len(lines) < 2 {
		t.Fatal("xref table has no subsection header")
	}
	header := strings.Fields(lines[0])
	if len(header) != 2 {
		t.Fatalf("xref subsection header malformed: %q", lines[0])
	}
	count, err := strconv.Atoi(header[1])
	if err != nil {
		t.Fatalf("xref count is not a number: %q", lines[0])
	}

	// lines[0] is the subsection header ("0 N"); lines[1] is object 0's own
	// entry (the free-list head, always "0000000000 65535 f ", no offset to
	// check); object k's entry is therefore lines[k+1].
	for objNum := 1; objNum < count; objNum++ {
		entry := strings.TrimRight(lines[objNum+1], " ")
		fields := strings.Fields(entry)
		if len(fields) < 2 {
			t.Fatalf("xref entry %d malformed: %q", objNum, lines[objNum])
		}
		offset, err := strconv.Atoi(fields[0])
		if err != nil {
			t.Fatalf("xref entry %d offset is not a number: %q", objNum, fields[0])
		}
		want := fmt.Sprintf("%d 0 obj", objNum)
		if offset+len(want) > len(doc) || string(doc[offset:offset+len(want)]) != want {
			t.Fatalf("xref entry for object %d points at offset %d, which does not start with %q",
				objNum, offset, want)
		}
	}
}

// TestPDFIsAWellFormedDocument is the structural check every other test here
// builds on: if the object offsets are wrong, no reader -- this test suite's
// own text extractor included -- can be trusted to see real content.
func TestPDFIsAWellFormedDocument(t *testing.T) {
	var buf bytes.Buffer
	if err := PDF(&buf, sampleFrameworks(), time.Now(), "Example Bank"); err != nil {
		t.Fatal(err)
	}
	assertWellFormedPDF(t, buf.Bytes())
}

// TestPDFCarriesTheControlsAndTheirEvidence. The document is worthless as an
// evidence report if the reason a control passed did not survive the trip
// from CSV's flattened column into prose.
func TestPDFCarriesTheControlsAndTheirEvidence(t *testing.T) {
	var buf bytes.Buffer
	if err := PDF(&buf, sampleFrameworks(), time.Now(), "Example Bank"); err != nil {
		t.Fatal(err)
	}
	text := extractPDFText(t, buf.Bytes())

	for _, want := range []string{
		"Example Bank", "Framework, Incorporated", "1.1", "A control",
		"a_probe", "not verifiable by this product",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered PDF text is missing %q\ngot:\n%s", want, text)
		}
	}
}

// TestPDFOmitsTheTenantNameWhenNotGiven -- the lookup that supplies it is a
// courtesy, not load-bearing (see handleComplianceExportPDF's own comment),
// so an empty string must not corrupt the title page.
func TestPDFOmitsTheTenantNameWhenNotGiven(t *testing.T) {
	var buf bytes.Buffer
	if err := PDF(&buf, sampleFrameworks(), time.Now(), ""); err != nil {
		t.Fatal(err)
	}
	assertWellFormedPDF(t, buf.Bytes())
	text := extractPDFText(t, buf.Bytes())
	if !strings.Contains(text, "Generated") {
		t.Errorf("subtitle line is missing entirely: %q", text)
	}
}

// TestPDFPaginatesWhenContentOverflowsOnePage. A real tenant evaluation is
// dozens of controls across several frameworks -- far more than one US Letter
// page holds at a readable size -- so pagination is not an edge case, it is
// the common case.
func TestPDFPaginatesWhenContentOverflowsOnePage(t *testing.T) {
	var controls []ControlStatus
	for i := 0; i < 60; i++ {
		controls = append(controls, ControlStatus{
			Ref: fmt.Sprintf("%d", i), Title: fmt.Sprintf("Control number %d", i),
			Requirement: "A sufficiently long requirement sentence so this control takes real vertical space on the page.",
			Severity:    SeverityHigh, Status: StatusSatisfied,
			Findings: []Finding{{ProbeID: "p", Status: StatusSatisfied, Summary: "evidenced", MeasuredAt: time.Now()}},
		})
	}
	frameworks := []FrameworkStatus{{ID: "f", Name: "Big Framework", Authority: "Somebody", Controls: controls}}

	var buf bytes.Buffer
	if err := PDF(&buf, frameworks, time.Now(), "Example Bank"); err != nil {
		t.Fatal(err)
	}
	assertWellFormedPDF(t, buf.Bytes())

	doc := buf.Bytes()
	pageCount := bytes.Count(doc, []byte("/Type /Page "))
	if pageCount < 2 {
		t.Fatalf("got %d pages for 60 controls, want at least 2 -- content did not paginate", pageCount)
	}

	// Every page must carry its own footer, or a reader who prints this loses
	// track of where they are in a multi-page report.
	footers := bytes.Count(doc, []byte(fmt.Sprintf("of %d", pageCount)))
	if footers != pageCount {
		t.Errorf("got %d page footers for %d pages, want one per page", footers, pageCount)
	}
}

// TestPDFWrapsLongLinesWithoutOverflowingTheMargin is the property the whole
// wrapText/charWidth estimate exists for: no rendered line may be wider than
// the page, whatever text a probe's Summary happens to contain. Checked for
// both faces -- a bold heading has to respect the same bound at its own,
// wider, per-character widths.
func TestPDFWrapsLongLinesWithoutOverflowingTheMargin(t *testing.T) {
	for _, bold := range []bool{false, true} {
		longWord := strings.Repeat("x", 40)
		lines := wrapText(strings.Repeat("word ", 40)+longWord, contentWidth, 10, bold)
		if len(lines) < 2 {
			t.Fatalf("bold=%v: 40 repeated words did not wrap at all: %v", bold, lines)
		}
		for _, l := range lines {
			if w := textWidth(l, 10, bold); w > contentWidth {
				t.Errorf("bold=%v: wrapped line %q is %.1fpt wide, wider than the %.1fpt content area",
					bold, l, w, contentWidth)
			}
		}
	}
}

// TestPDFHardBreaksAWordLongerThanThePage. A URL or identifier with no space
// in it must not be silently clipped by the renderer for want of a place to
// wrap.
func TestPDFHardBreaksAWordLongerThanThePage(t *testing.T) {
	longWord := strings.Repeat("y", 400)
	lines := wrapText(longWord, contentWidth, 10, false)
	if len(lines) < 2 {
		t.Fatalf("a 400-character word produced only %d line(s), want it split", len(lines))
	}
	for _, l := range lines {
		if w := textWidth(l, 10, false); w > contentWidth {
			t.Errorf("hard-broken chunk %q is %.1fpt wide, wider than %.1fpt", l, w, contentWidth)
		}
	}
	if strings.Join(lines, "") != longWord {
		t.Errorf("hard-breaking lost or reordered characters: got %d, want %d total",
			len(strings.Join(lines, "")), len(longWord))
	}
}

// TestCharWidthMatchesTheRealHelveticaMetricsForNotoriouslyWideCharacters
// pins the AFM table itself, independent of wrapText -- a self-consistency
// check inside wrapText alone (wrap, then measure with the same table)
// cannot catch a table that is wrong but internally consistent, which is
// exactly the shape of bug an earlier, heuristic version of charWidth had:
// '@', '%', '&' and 'W' all measured narrower than Helvetica's real advance
// width, which is not a hypothetical -- a tenant's own display name is free
// text that reaches the PDF's subtitle line unfiltered by anything but
// sanitizePDFText.
func TestCharWidthMatchesTheRealHelveticaMetricsForNotoriouslyWideCharacters(t *testing.T) {
	cases := []struct {
		r            rune
		want1000     int
		wantBold1000 int
	}{
		{'@', 1015, 975},
		{'%', 889, 889},
		{'&', 667, 722},
		{'W', 944, 944},
		{'M', 833, 833},
	}
	for _, c := range cases {
		if got := charWidth(c.r, false); got != float64(c.want1000)/1000.0 {
			t.Errorf("charWidth(%q, false) = %v, want %v (real Helvetica AFM width)",
				c.r, got, float64(c.want1000)/1000.0)
		}
		if got := charWidth(c.r, true); got != float64(c.wantBold1000)/1000.0 {
			t.Errorf("charWidth(%q, true) = %v, want %v (real Helvetica-Bold AFM width)",
				c.r, got, float64(c.wantBold1000)/1000.0)
		}
	}
}

// TestCharWidthTableCoversEveryPrintableASCIICharacter -- sanitizePDFText
// only ever hands wrapText a rune in this exact range (or a space, handled
// separately), so a gap in either table would silently fall through to the
// generous 0.9 default for a real character, which is exactly the kind of
// drift a manually-transcribed 94-entry table is at risk of.
func TestCharWidthTableCoversEveryPrintableASCIICharacter(t *testing.T) {
	for r := rune('!'); r <= '~'; r++ {
		for _, bold := range []bool{false, true} {
			if w := charWidth(r, bold); w == 0.9 {
				t.Errorf("charWidth(%q, bold=%v) fell through to the unmapped-rune default -- "+
					"the AFM table is missing this character", r, bold)
			}
		}
	}
}

// TestPDFSanitizesTextOutsideThePrintableASCIIRange. Every string this
// package writes today is our own, but a future probe or catalogue entry
// should degrade rather than corrupt the content stream the moment it
// includes anything else.
func TestPDFSanitizesTextOutsideThePrintableASCIIRange(t *testing.T) {
	got := sanitizePDFText("café — 100% ✅ done\nand a second line")
	for _, r := range got {
		if r != ' ' && (r < 0x20 || r > 0x7e) {
			t.Fatalf("sanitized text still carries a non-printable-ASCII rune %q: %q", r, got)
		}
	}
	if strings.Contains(got, "\n") {
		t.Errorf("sanitized text still carries a raw newline, which would break the content stream: %q", got)
	}
}

// TestPDFEscapesParenthesesAndBackslashes -- PDF's literal-string syntax is
// "(...)", so an unescaped paren or backslash in evidence text (a probe
// summary quoting a path, or the punctuation CSV's own test guards) would
// terminate the string early and corrupt every operator after it.
func TestPDFEscapesParenthesesAndBackslashes(t *testing.T) {
	got := escapePDFString(`a (nested) path \with\ backslashes`)
	if strings.Contains(got, `(nested)`) {
		t.Errorf("parentheses were not escaped: %q", got)
	}
	if !strings.Contains(got, `\(nested\)`) {
		t.Errorf("expected escaped parentheses, got %q", got)
	}
	if !strings.Contains(got, `\\with\\`) {
		t.Errorf("expected escaped backslashes, got %q", got)
	}
}

// TestPDFEvidenceSurvivesPunctuationTheSameWayCSVsDoes -- the CSV export has
// TestPunctuationInEvidenceDoesNotBreakTheColumns for exactly this text; the
// PDF path escapes rather than delimits, but the same source string must
// still come through the round trip.
func TestPDFEvidenceSurvivesPunctuationTheSameWayCSVsDoes(t *testing.T) {
	var buf bytes.Buffer
	if err := PDF(&buf, sampleFrameworks(), time.Now(), "Example Bank"); err != nil {
		t.Fatal(err)
	}
	assertWellFormedPDF(t, buf.Bytes())
	text := extractPDFText(t, buf.Bytes())
	if !strings.Contains(text, `"within"`) {
		t.Errorf("the quoted phrase in evidence text did not survive: %q", text)
	}
}

// TestStatusColorDistinguishesAGapFromAnEvidencedControl. The whole point of
// colouring the status line is that a reader skimming a long report can tell
// red from green without reading every word -- if the three statuses that
// are not "satisfied" ever collapsed onto the same colour as satisfied, that
// signal would silently stop working.
func TestStatusColorDistinguishesAGapFromAnEvidencedControl(t *testing.T) {
	satisfied := statusColor(StatusSatisfied)
	gap := statusColor(StatusGap)
	if satisfied == gap {
		t.Fatalf("StatusSatisfied and StatusGap render in the same colour: %v", satisfied)
	}
}
