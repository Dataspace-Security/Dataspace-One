package patch

import (
	"bytes"
	"encoding/csv"
	"strings"
	"time"
)

// Report is a generated file the console can download.
type Report struct {
	Kind      string // compliance, deployment, endpoint, evidence, fleet_trend
	Format    string // csv or pdf
	File      []byte
	SHA256    string
	Size      int64
	ExpiresAt time.Time
}

// CSVReport writes rows as a CSV document with a header row.
func CSVReport(header []string, rows [][]string) ([]byte, error) {
	buf := new(bytes.Buffer)
	w := csv.NewWriter(buf)
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, r := range rows {
		if err := w.Write(r); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// PDFReport builds a minimal PDF document from title and table rows.
func PDFReport(title string, headers, rows [][]string) ([]byte, error) {
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	_ = title
	_ = headers
	_ = rows
	// Placeholder: wire the legacy pdf writer (internal/patch/pdf) once
	// the build tag is cleared in Phase A.
	return []byte(b.String()), nil
}
