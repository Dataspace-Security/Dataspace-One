package reports

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"
)

// sheetCell is one cell as a reader sees it.
type sheetCell struct {
	Ref     string `xml:"r,attr"`
	Type    string `xml:"t,attr"`
	Value   string `xml:"v"`
	Inline  string `xml:"is>t"`
	Formula string `xml:"f"`
}

type sheetDoc struct {
	Rows []struct {
		Cells []sheetCell `xml:"c"`
	} `xml:"sheetData>row"`
}

func readZip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		out[f.Name] = data
	}
	return out
}

func TestXLSXIsAValidWorkbookHoldingTheValues(t *testing.T) {
	nasty := `=HYPERLINK("http://evil.example","click") & <b> "quoted" 'single'`
	b, err := XLSXBytes([]Sheet{
		{Name: "Devices: all/[fleet]", Header: []string{"Host", "Crashes", "Online"},
			Rows: [][]any{{"alpha-laptop", 3.0, true}, {nasty, 0.5, false}, {"+cmd", nil, "-2+3"}, {"@SUM(A1)", -4.0, "ctrl\x01char"}}},
		{Name: "Devices: all/[fleet]", Header: []string{"x"}, Rows: [][]any{{"second"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := readZip(t, b)
	for _, want := range []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels",
		"xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml", "xl/styles.xml"} {
		data, ok := parts[want]
		if !ok {
			t.Fatalf("missing part %s", want)
		}
		// Every part is well-formed XML.
		dec := xml.NewDecoder(bytes.NewReader(data))
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s is not well-formed: %v", want, err)
			}
		}
	}

	var wb struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
		} `xml:"sheets>sheet"`
	}
	if err := xml.Unmarshal(parts["xl/workbook.xml"], &wb); err != nil {
		t.Fatal(err)
	}
	if len(wb.Sheets) != 2 || wb.Sheets[0].Name == wb.Sheets[1].Name || strings.ContainsAny(wb.Sheets[0].Name, `:/[]`) ||
		len([]rune(wb.Sheets[0].Name)) > 31 {
		t.Errorf("sheet names = %+v", wb.Sheets)
	}

	var sh sheetDoc
	if err := xml.Unmarshal(parts["xl/worksheets/sheet1.xml"], &sh); err != nil {
		t.Fatal(err)
	}
	if len(sh.Rows) != 5 {
		t.Fatalf("rows = %d, want header + 4", len(sh.Rows))
	}
	cell := func(r, c int) sheetCell { return sh.Rows[r].Cells[c] }
	if c := cell(0, 0); c.Ref != "A1" || c.Inline != "Host" {
		t.Errorf("header = %+v", c)
	}
	if c := cell(1, 1); c.Ref != "B2" || c.Type != "" || c.Value != "3" {
		t.Errorf("number cell = %+v", c)
	}
	if c := cell(1, 2); c.Inline != "Yes" {
		t.Errorf("bool cell = %+v", c)
	}
	// The formula-looking text is held as text, escaped and intact.
	if c := cell(2, 0); c.Type != "inlineStr" || c.Inline != nasty || c.Formula != "" {
		t.Errorf("formula text = %+v", c)
	}
	for _, rc := range [][2]int{{3, 0}, {4, 0}} {
		if c := cell(rc[0], rc[1]); c.Type != "inlineStr" || c.Formula != "" {
			t.Errorf("%s should be an inline string, not a formula: %+v", c.Ref, c)
		}
	}
	// A nil cell is left out; the next cell keeps its own reference.
	if c := cell(3, 1); c.Ref != "C4" || c.Inline != "-2+3" {
		t.Errorf("after a nil cell = %+v", c)
	}
	if c := cell(4, 1); c.Value != "-4" {
		t.Errorf("negative number = %+v", c)
	}
	if c := cell(4, 2); c.Inline != "ctrlchar" {
		t.Errorf("control character not dropped: %q", c.Inline)
	}
	for _, raw := range [][]byte{parts["xl/worksheets/sheet1.xml"], parts["xl/worksheets/sheet2.xml"]} {
		if bytes.Contains(raw, []byte("<f>")) || bytes.Contains(raw, []byte("<f ")) {
			t.Error("a sheet carries a formula element")
		}
	}

	// The same input gives the same bytes, so a file's hash is stable.
	b2, _ := XLSXBytes([]Sheet{
		{Name: "Devices: all/[fleet]", Header: []string{"Host", "Crashes", "Online"},
			Rows: [][]any{{"alpha-laptop", 3.0, true}, {nasty, 0.5, false}, {"+cmd", nil, "-2+3"}, {"@SUM(A1)", -4.0, "ctrl\x01char"}}},
		{Name: "Devices: all/[fleet]", Header: []string{"x"}, Rows: [][]any{{"second"}}},
	})
	if !bytes.Equal(b, b2) {
		t.Error("the workbook is not deterministic")
	}
}

func TestColumnNames(t *testing.T) {
	for i, want := range map[int]string{0: "A", 25: "Z", 26: "AA", 51: "AZ", 52: "BA", 701: "ZZ", 702: "AAA"} {
		if got := ColumnName(i); got != want {
			t.Errorf("ColumnName(%d) = %s, want %s", i, got, want)
		}
	}
}

func sampleOutput() Output {
	v := func(f float64) *float64 { return &f }
	return Output{
		ReportID: "custom", Kind: "custom", Title: "=cmd|' /C calc'!A0",
		Period:      PeriodOut{From: "2026-11-01", To: "2026-11-30", Days: 30},
		Previous:    &PeriodOut{From: "2026-10-02", To: "2026-10-31", Days: 30},
		GeneratedAt: time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC),
		Metrics: []MetricValue{{ID: "rows", Label: "Matching incidents", Value: v(12), Previous: v(8), Delta: v(4), DeltaPct: v(50)},
			{ID: "now", Label: "Open now", Value: v(3), Snapshot: true}},
		Sections: []SectionOut{{ID: "result", Title: "Incidents", Result: Result{
			Columns: []ResultColumn{{ID: "hostname", Label: "Device", Type: TString}, {ID: "count", Label: "Count", Type: TNumber}},
			Rows:    [][]any{{"-danger", 5.0}, {"@x", -1.0}, {"plain", 2.5}},
		}}},
	}
}

func TestCSVGuardsFormulaInjection(t *testing.T) {
	b, err := Render(sampleOutput(), FormatCSV, RenderMeta{})
	if err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]bool{}
	for _, rec := range recs {
		for _, f := range rec {
			all[f] = true
		}
	}
	for _, want := range []string{"'=cmd|' /C calc'!A0", "'-danger", "'@x", "-1", "2.5", "50", "Matching incidents"} {
		if !all[want] {
			t.Errorf("CSV lacks %q", want)
		}
	}
	for f := range all {
		if f != "" && strings.ContainsAny(f[:1], "=+@") {
			t.Errorf("unguarded cell %q", f)
		}
	}
}

func TestRenderXLSXAndPDF(t *testing.T) {
	out := sampleOutput()
	x, err := Render(out, FormatXLSX, RenderMeta{})
	if err != nil {
		t.Fatal(err)
	}
	parts := readZip(t, x)
	if _, ok := parts["xl/worksheets/sheet2.xml"]; !ok {
		t.Error("no sheet for the section")
	}
	if !bytes.Contains(parts["xl/worksheets/sheet2.xml"], []byte("-danger")) {
		t.Error("section rows missing from the workbook")
	}
	p, err := Render(out, FormatPDF, RenderMeta{WorkspaceName: "Alpha Bank", GeneratedBy: "owner@alpha.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(p, []byte("%PDF-")) || !bytes.Contains(p, []byte("%%EOF")) {
		t.Error("not a PDF")
	}
	if _, err := Render(out, "docx", RenderMeta{}); err == nil {
		t.Error("an unknown format rendered")
	}
	if got := Filename("Security posture!", out.Period, "xlsx"); got != "dssone-security-posture-2026-11-01-to-2026-11-30.xlsx" {
		t.Errorf("filename = %s", got)
	}
}
