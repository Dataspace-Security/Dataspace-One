package reports

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
)

// Export formats.
const (
	FormatCSV  = "csv"
	FormatXLSX = "xlsx"
	FormatPDF  = "pdf"
)

// ValidFormat reports whether f is an export format.
func ValidFormat(f string) bool { return f == FormatCSV || f == FormatXLSX || f == FormatPDF }

// ContentType is the media type of an export.
func ContentType(format string) string {
	switch format {
	case FormatCSV:
		return "text/csv; charset=utf-8"
	case FormatXLSX:
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	}
	return "application/pdf"
}

// Filename is the download name of an export.
func Filename(title string, p PeriodOut, format string) string {
	slug := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '-'
	}, title)
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	slug = strings.Trim(slug, "-")
	if len(slug) > 60 {
		slug = strings.TrimRight(slug[:60], "-")
	}
	if slug == "" {
		slug = "report"
	}
	return fmt.Sprintf("dssone-%s-%s-to-%s.%s", slug, p.From, p.To, format)
}

// RenderMeta is what a rendered file says about where it came from.
type RenderMeta struct {
	WorkspaceName string
	GeneratedBy   string
}

// Render writes a run in a format.
func Render(out Output, format string, meta RenderMeta) ([]byte, error) {
	switch format {
	case FormatCSV:
		return renderCSV(out)
	case FormatXLSX:
		return XLSXBytes(sheetsOf(out))
	case FormatPDF:
		var buf bytes.Buffer
		if err := compliance.ReportPDF(&buf, pdfDoc(out, meta)); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return nil, invalid("format must be csv, xlsx or pdf")
}

// CSVSafe guards a text cell against formula injection when the CSV is
// opened in a spreadsheet: a value that begins with = + - @ (or a tab or
// carriage return, which some spreadsheets skip before looking) is
// prefixed with an apostrophe so it is shown as text and never evaluated.
// Numbers are written as numbers and need no guard.
func CSVSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func csvCell(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return CSVSafe(cellText(v))
}

func renderCSV(out Output) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	write := func(rec ...string) { _ = w.Write(rec) }
	write(CSVSafe(out.Title))
	write("Period", out.Period.From, out.Period.To)
	if out.Previous != nil {
		write("Compared with", out.Previous.From, out.Previous.To)
	}
	write("Generated", out.GeneratedAt.UTC().Format(time.RFC3339))
	write()
	if len(out.Metrics) > 0 {
		write("Summary", "Value", "Previous period", "Change", "Change %")
		for _, m := range out.Metrics {
			write(CSVSafe(m.Label), numText(m.Value), numText(m.Previous), numText(m.Delta), numText(m.DeltaPct))
		}
		write()
	}
	for _, s := range out.Sections {
		write(CSVSafe(s.Title))
		header := make([]string, len(s.Result.Columns))
		for i, c := range s.Result.Columns {
			header[i] = CSVSafe(c.Label)
		}
		write(header...)
		for _, r := range s.Result.Rows {
			rec := make([]string, len(r))
			for i, v := range r {
				rec[i] = csvCell(v)
			}
			write(rec...)
		}
		if s.Result.Truncated {
			write(fmt.Sprintf("Only the first %d rows are included.", s.Result.Limit))
		}
		write()
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func numText(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}

func sheetsOf(out Output) []Sheet {
	summary := Sheet{Name: "Summary", Header: []string{"Figure", "Value", "Previous period", "Change", "Change %"}}
	summary.Rows = append(summary.Rows,
		[]any{"Report", out.Title},
		[]any{"Period", out.Period.From + " to " + out.Period.To},
	)
	if out.Previous != nil {
		summary.Rows = append(summary.Rows, []any{"Compared with", out.Previous.From + " to " + out.Previous.To})
	}
	summary.Rows = append(summary.Rows, []any{"Generated", out.GeneratedAt.UTC().Format(time.RFC3339)}, []any{})
	for _, m := range out.Metrics {
		summary.Rows = append(summary.Rows, []any{m.Label, ptrAny(m.Value), ptrAny(m.Previous), ptrAny(m.Delta), ptrAny(m.DeltaPct)})
	}
	sheets := []Sheet{summary}
	for _, s := range out.Sections {
		sh := Sheet{Name: s.Title}
		for _, c := range s.Result.Columns {
			sh.Header = append(sh.Header, c.Label)
		}
		sh.Rows = s.Result.Rows
		if s.Result.Truncated {
			sh.Rows = append(append([][]any{}, sh.Rows...), []any{fmt.Sprintf("Only the first %d rows are included.", s.Result.Limit)})
		}
		sheets = append(sheets, sh)
	}
	return sheets
}

func ptrAny(v *float64) any {
	if v == nil {
		return nil
	}
	return *v
}

// FormatNumber prints a figure for people: whole numbers without decimals,
// others to at most two places.
func FormatNumber(v *float64, unit string) string {
	if v == nil {
		return ""
	}
	s := strconv.FormatFloat(*v, 'f', -1, 64)
	if *v != float64(int64(*v)) {
		s = strconv.FormatFloat(*v, 'f', 2, 64)
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if unit == "%" {
		return s + "%"
	}
	if unit != "" {
		return s + " " + unit
	}
	return s
}

func changeText(m MetricValue) string {
	if m.Delta == nil {
		return ""
	}
	sign := ""
	if *m.Delta > 0 {
		sign = "+"
	}
	unit := m.Unit
	if unit == "%" {
		unit = " pts"
	}
	s := sign + FormatNumber(m.Delta, "") + unit
	if m.DeltaPct != nil && m.Unit != "%" {
		s += fmt.Sprintf(" (%s%s%%)", map[bool]string{true: "+", false: ""}[*m.DeltaPct > 0], FormatNumber(m.DeltaPct, ""))
	}
	return s
}

func pdfDoc(out Output, meta RenderMeta) compliance.ReportDoc {
	doc := compliance.ReportDoc{
		Title: out.Title, Description: out.Description, WorkspaceName: meta.WorkspaceName,
		Period:      out.Period.From + " to " + out.Period.To,
		GeneratedAt: out.GeneratedAt, GeneratedBy: meta.GeneratedBy,
	}
	if out.Previous != nil {
		doc.Previous = out.Previous.From + " to " + out.Previous.To
	}
	for _, m := range out.Metrics {
		rm := compliance.ReportMetric{Label: m.Label, Value: FormatNumber(m.Value, m.Unit)}
		if m.Snapshot {
			rm.Label += " (now)"
		} else if out.Previous != nil {
			rm.Previous = FormatNumber(m.Previous, m.Unit)
			rm.Change = changeText(m)
			if rm.Previous == "" {
				rm.Previous = "-"
			}
		}
		doc.Metrics = append(doc.Metrics, rm)
	}
	for _, s := range out.Sections {
		t := compliance.ReportTable{Title: s.Title}
		if s.Snapshot {
			t.Note = "As it stands now; the period does not narrow this table."
		}
		if s.Result.Truncated {
			t.Note = strings.TrimSpace(t.Note + fmt.Sprintf(" Only the first %d rows were read.", s.Result.Limit))
		}
		for _, c := range s.Result.Columns {
			t.Header = append(t.Header, c.Label)
		}
		for _, r := range s.Result.Rows {
			row := make([]string, len(r))
			for i, v := range r {
				if f, ok := v.(float64); ok {
					row[i] = FormatNumber(&f, "")
				} else {
					row[i] = cellText(v)
				}
			}
			t.Rows = append(t.Rows, row)
		}
		doc.Tables = append(doc.Tables, t)
	}
	return doc
}
