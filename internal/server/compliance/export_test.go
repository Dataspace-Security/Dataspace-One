package compliance

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

func sampleFrameworks() []FrameworkStatus {
	measured := time.Date(2026, 9, 12, 10, 30, 0, 0, time.UTC)
	return []FrameworkStatus{{
		ID: "f", Name: "Framework, Incorporated", Authority: "Somebody",
		Controls: []ControlStatus{
			{
				Ref: "1.1", Title: "A control", Requirement: "Something must hold.",
				Severity: SeverityHigh, Status: StatusSatisfied,
				Findings: []Finding{{
					ProbeID: "a_probe", Status: StatusSatisfied,
					Summary: `3 of 4 devices reported, "within" the window`, MeasuredAt: measured,
				}},
			},
			{
				Ref: "1.2", Title: "Unverifiable", Requirement: "Doors lock.",
				Severity: SeverityMedium, Status: StatusManual,
				Note:     "not visible from software",
				Findings: []Finding{},
			},
		},
	}}
}

func parseCSV(t *testing.T, body []byte) [][]string {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("the export is not valid CSV: %v", err)
	}
	return rows
}

// TestTheExportIsOneRowPerControl. The row is the unit a GRC tool imports and
// the unit an auditor asks about, so it has to be the unit the file uses.
func TestTheExportIsOneRowPerControl(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, sampleFrameworks(), time.Now()); err != nil {
		t.Fatal(err)
	}

	rows := parseCSV(t, buf.Bytes())
	if len(rows) != 3 { // header plus two controls
		t.Fatalf("got %d rows, want a header and two controls", len(rows))
	}
	if rows[1][2] != "1.1" || rows[2][2] != "1.2" {
		t.Errorf("the reference column is wrong: %v / %v", rows[1], rows[2])
	}
}

// A summary containing a comma and a quote is ordinary -- probes are written to
// read as English. encoding/csv handles it; this checks nobody replaces it with
// string concatenation later, which is the classic way an export starts
// corrupting one row in fifty.
func TestPunctuationInEvidenceDoesNotBreakTheColumns(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, sampleFrameworks(), time.Now()); err != nil {
		t.Fatal(err)
	}

	rows := parseCSV(t, buf.Bytes())
	header := rows[0]
	for i, r := range rows {
		if len(r) != len(header) {
			t.Fatalf("row %d has %d columns, header has %d: %v", i, len(r), len(header), r)
		}
	}
	if !strings.Contains(rows[1][7], `"within"`) {
		t.Errorf("the quoted phrase was lost from the evidence column: %q", rows[1][7])
	}
}

// TestManualIsSpeltOutForAnOutsideReader. "manual" means something in this
// package and nothing in a spreadsheet, and the one reading it must not survive
// is "fine".
func TestManualIsSpeltOutForAnOutsideReader(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, sampleFrameworks(), time.Now()); err != nil {
		t.Fatal(err)
	}

	rows := parseCSV(t, buf.Bytes())
	status := rows[2][6]
	if status == "manual" || status == "" {
		t.Fatalf("status column reads %q; a reader outside this codebase cannot tell "+
			"that from a pass", status)
	}
	if !strings.Contains(status, "not verifiable") {
		t.Errorf("status = %q, want something that says the product cannot check it", status)
	}
}

// A control nobody measured must not carry a measurement time. Stamping the
// export time on it would imply somebody looked.
func TestAnUnmeasuredControlHasNoMeasurementTime(t *testing.T) {
	var buf bytes.Buffer
	generated := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	if err := CSV(&buf, sampleFrameworks(), generated); err != nil {
		t.Fatal(err)
	}

	rows := parseCSV(t, buf.Bytes())
	if rows[2][8] != "" {
		t.Fatalf("the unverifiable control carries measured_at %q, implying it was checked",
			rows[2][8])
	}
	if rows[1][8] == "" {
		t.Error("the measured control carries no measurement time")
	}
}

// The evidence has to be in the file. An export listing statuses without the
// query behind each is the list of assertions this feature refuses to produce.
func TestTheExportCarriesItsEvidence(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, sampleFrameworks(), time.Now()); err != nil {
		t.Fatal(err)
	}

	rows := parseCSV(t, buf.Bytes())
	if !strings.Contains(rows[1][7], "a_probe") {
		t.Errorf("the evidence column does not name the check: %q", rows[1][7])
	}
	if !strings.Contains(rows[1][7], "3 of 4 devices") {
		t.Errorf("the evidence column does not carry the measurement: %q", rows[1][7])
	}
}

// The gap export expands the grouping the console collapses: a tool filtering
// by framework needs one row per affected control.
func TestTheGapExportExpandsTheGrouping(t *testing.T) {
	gaps := []Gap{{
		ProbeID: "siem_forwarding", Summary: "no destination", Severity: SeverityCritical,
		Controls: []GapControl{
			{Framework: "A", Ref: "1", Title: "One"},
			{Framework: "B", Ref: "2", Title: "Two"},
		},
	}}

	var buf bytes.Buffer
	if err := GapsCSV(&buf, gaps); err != nil {
		t.Fatal(err)
	}

	rows := parseCSV(t, buf.Bytes())
	if len(rows) != 3 { // header plus one row per affected control
		t.Fatalf("got %d rows for one gap across two controls, want 3", len(rows))
	}
	if rows[1][3] != "A" || rows[2][3] != "B" {
		t.Errorf("the framework column is wrong: %v / %v", rows[1], rows[2])
	}
	// The finding is repeated on both rows on purpose: a filtered view showing
	// only framework B must still say what is wrong.
	if rows[2][2] != "no destination" {
		t.Errorf("the second row lost the finding: %v", rows[2])
	}
}

func TestAnEmptyGapListStillWritesAHeader(t *testing.T) {
	var buf bytes.Buffer
	if err := GapsCSV(&buf, nil); err != nil {
		t.Fatal(err)
	}
	rows := parseCSV(t, buf.Bytes())
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want just the header", len(rows))
	}
}
