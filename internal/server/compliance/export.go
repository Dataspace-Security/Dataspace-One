package compliance

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"
)

// CSV writes the evaluation as one row per control.
//
// One row per control, not per framework or per finding, because the row is the
// unit a GRC tool imports and the unit an auditor asks about. The evidence is
// flattened into a column rather than dropped: an export that omitted why a
// control passed would be a list of assertions, which is what this whole
// feature refuses to produce.
//
// Deliberately not the same shape as the API's JSON. JSON is for the console,
// which can nest; a spreadsheet cannot, and pretending otherwise produces a
// file with a JSON blob in column G that nobody can filter on.
func CSV(w io.Writer, frameworks []FrameworkStatus, generatedAt time.Time) error {
	out := csv.NewWriter(w)

	header := []string{
		"framework", "authority", "reference", "control", "requirement",
		"severity", "status", "evidence", "measured_at", "note",
	}
	if err := out.Write(header); err != nil {
		return err
	}

	for _, fw := range frameworks {
		for _, c := range fw.Controls {
			row := []string{
				fw.Name, fw.Authority, c.Ref, c.Title, c.Requirement,
				string(c.Severity), statusLabel(c.Status),
				evidenceColumn(c), measuredColumn(c, generatedAt), c.Note,
			}
			if err := out.Write(row); err != nil {
				return err
			}
		}
	}

	out.Flush()
	return out.Error()
}

// statusLabel is the wording a reader outside this codebase sees.
//
// "manual" is a word that means something here and nothing in a spreadsheet, so
// the export spells it out. A column reading "manual" invites the reader to
// interpret it, and the one interpretation that must not survive is "fine".
func statusLabel(s Status) string {
	switch s {
	case StatusSatisfied:
		return "evidenced"
	case StatusGap:
		return "gap"
	case StatusManual:
		return "not verifiable by this product"
	case StatusUnknown:
		return "could not be checked"
	default:
		return string(s)
	}
}

func evidenceColumn(c ControlStatus) string {
	if len(c.Findings) == 0 {
		return ""
	}
	parts := make([]string, 0, len(c.Findings))
	for _, f := range c.Findings {
		parts = append(parts, fmt.Sprintf("%s: %s", f.ProbeID, f.Summary))
	}
	return strings.Join(parts, " | ")
}

// measuredColumn is when the evidence was taken, which is not the same as when
// the file was produced. A control with no probes was never measured, and
// stamping the export time on it would imply somebody looked.
func measuredColumn(c ControlStatus, generatedAt time.Time) string {
	var newest time.Time
	for _, f := range c.Findings {
		if f.MeasuredAt.After(newest) {
			newest = f.MeasuredAt
		}
	}
	if newest.IsZero() {
		return ""
	}
	return newest.UTC().Format(time.RFC3339)
}

// GapsCSV writes the remediation list, one row per affected control.
//
// Flattened here where the console groups, because the two are read
// differently: the console is worked through by a person who wants the fix
// listed once, and the export is filtered and pivoted by a tool that wants the
// join expanded.
func GapsCSV(w io.Writer, gaps []Gap) error {
	out := csv.NewWriter(w)

	if err := out.Write([]string{
		"severity", "check", "finding", "framework", "reference", "control",
	}); err != nil {
		return err
	}

	for _, g := range gaps {
		for _, c := range g.Controls {
			if err := out.Write([]string{
				string(g.Severity), g.ProbeID, g.Summary,
				c.Framework, c.Ref, c.Title,
			}); err != nil {
				return err
			}
		}
	}

	out.Flush()
	return out.Error()
}
