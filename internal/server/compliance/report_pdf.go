package compliance

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// A Reports (PRD 19) document as a PDF, drawn with the same hand-rolled
// writer as the report packs and invoices: a title, the period, the summary
// figures with their change on the previous period, and each section's
// table. It lives here only because the PDF writer does; the report itself
// is built in internal/server/reports.

// ReportMetric is one summary figure as the PDF prints it.
type ReportMetric struct {
	Label string
	// Value, Previous and Change are already formatted ("" for none).
	Value    string
	Previous string
	Change   string
}

// ReportTable is one section of the report.
type ReportTable struct {
	Title  string
	Note   string
	Header []string
	Rows   [][]string
}

// ReportDoc is everything a report PDF prints.
type ReportDoc struct {
	Title         string
	Description   string
	WorkspaceName string
	Period        string
	Previous      string
	GeneratedAt   time.Time
	GeneratedBy   string
	Metrics       []ReportMetric
	Tables        []ReportTable
}

// MaxReportPDFRows bounds the rows one section prints: a PDF is read, not
// processed, and the CSV and Excel exports carry every row.
const MaxReportPDFRows = 500

// ReportPDF writes one report.
func ReportPDF(w io.Writer, in ReportDoc) error {
	b := newPDFBuilder()
	b.addLine(pdfLine{text: in.Title, font: fontBold, size: 18, gapAfter: 4})
	sub := "Period: " + in.Period
	if in.WorkspaceName != "" {
		sub = in.WorkspaceName + "  -  " + sub
	}
	b.addLine(pdfLine{text: sub, font: fontRegular, size: 10, gapAfter: 2})
	if in.Previous != "" {
		b.addLine(pdfLine{text: "Compared with: " + in.Previous, font: fontRegular, size: 10, gapAfter: 2})
	}
	gen := fmt.Sprintf("Generated %s UTC", in.GeneratedAt.UTC().Format("2 January 2006 15:04"))
	if in.GeneratedBy != "" {
		gen += " by " + in.GeneratedBy
	}
	b.addLine(pdfLine{text: gen, font: fontRegular, size: 9, gapAfter: 10})
	if in.Description != "" {
		b.addLine(pdfLine{text: in.Description, font: fontRegular, size: 10, gapAfter: 10})
	}

	if len(in.Metrics) > 0 {
		b.addLine(pdfLine{text: "Summary", font: fontBold, size: 13, gapBefore: 4, gapAfter: 4})
		for _, m := range in.Metrics {
			line := m.Label + ": " + orDash(m.Value)
			if m.Previous != "" || m.Change != "" {
				line += fmt.Sprintf("   (previous period %s, change %s)", orDash(m.Previous), orDash(m.Change))
			}
			b.addLine(pdfLine{text: line, font: fontRegular, size: 10, gapAfter: 2})
		}
	}

	for _, t := range in.Tables {
		b.addLine(pdfLine{text: t.Title, font: fontBold, size: 13, gapBefore: 12, gapAfter: 4})
		if t.Note != "" {
			b.addLine(pdfLine{text: t.Note, font: fontRegular, size: 9, gapAfter: 4})
		}
		if len(t.Rows) == 0 {
			b.addLine(pdfLine{text: "Nothing to show for this period.", font: fontRegular, size: 9.5})
			continue
		}
		b.addLine(pdfLine{text: strings.Join(t.Header, "  |  "), font: fontBold, size: 8.5, gapAfter: 2})
		for i, r := range t.Rows {
			if i == MaxReportPDFRows {
				b.addLine(pdfLine{text: fmt.Sprintf("... and %d more row(s); the CSV and Excel exports carry them all.",
					len(t.Rows)-MaxReportPDFRows), font: fontRegular, size: 8.5, gapBefore: 2})
				break
			}
			b.addLine(pdfLine{text: strings.Join(r, "  |  "), font: fontRegular, size: 8.5, gapAfter: 1})
		}
	}
	b.addLine(pdfLine{
		text: "Figures are measured from this workspace's own records at the time of generation. " +
			"People are not named in reports; device groups stand in for departments.",
		font: fontRegular, size: 8.5, gapBefore: 14,
	})
	return b.write(w)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
