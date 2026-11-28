package compliance

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// A report pack is the document a compliance officer hands a regulator: one
// framework, one period, one PDF. A cover page that says what it is and how
// to read it, a summary page, and then every control with its status, the
// evidence behind it (masked), and the date range it was observed over.
//
// It is built with the same hand-rolled PDF writer as the console's PDF
// export (pdf.go), for the reason that file gives: a report that is text,
// headings and page numbers is well inside what the bare PDF object model
// can express, and this codebase does not take a dependency it can avoid.
//
// "Observed over" is the part a live evaluation cannot answer. A status is
// measured now; a regulator asks about the quarter. The daily compliance
// snapshots (snapshot.go) are the record of the quarter, so a pack reads
// them for the period and says, per control, on how many of the recorded
// days it was evidenced -- and says plainly when the period has no
// recorded days at all, rather than letting today's status stand in for a
// quarter nobody measured.

// PackInput is everything one pack is built from.
type PackInput struct {
	// Framework is the evaluation as it stands when the pack is generated.
	Framework  FrameworkStatus
	TenantName string
	// From and To are the period the pack covers, inclusive dates in UTC.
	From, To    time.Time
	GeneratedAt time.Time
	// GeneratedBy says who asked: a person's address, or the schedule's
	// name for a scheduled run.
	GeneratedBy string
	// History is the framework's daily snapshots within the period.
	History []DatedStatus
	// Owners maps a control ref to the member who answers for it
	// (gaps-p8, GB9). Optional.
	Owners map[string]string
	// Outside maps a control ref to the outside-evidence documents on file
	// for it. Listed, never counted as evidenced: nothing in the product
	// checked them. Optional.
	Outside map[string][]OutsideDoc
}

// OutsideDoc is one uploaded outside-evidence document, as a pack lists it.
type OutsideDoc struct {
	Filename   string
	SHA256Hex  string
	SizeBytes  int
	UploadedAt time.Time
	UploadedBy string
}

// outsideLine is one document as a pack's line says it.
func outsideLine(d OutsideDoc) string {
	sum := d.SHA256Hex
	if len(sum) > 16 {
		sum = sum[:16] + "..."
	}
	by := ""
	if d.UploadedBy != "" {
		by = " by " + d.UploadedBy
	}
	return fmt.Sprintf("%s (SHA-256 %s, uploaded %s%s; not checked by this product)",
		d.Filename, sum, d.UploadedAt.UTC().Format("2 Jan 2006"), by)
}

// DatedStatus is one day's stored evaluation of one framework.
type DatedStatus struct {
	On        time.Time
	Framework FrameworkStatus
}

// DecodeDatedStatus reads one framework's part of a stored snapshot
// document (store.DatedFramework.Document).
func DecodeDatedStatus(on time.Time, document []byte) (DatedStatus, error) {
	var fw FrameworkStatus
	if err := json.Unmarshal(document, &fw); err != nil {
		return DatedStatus{}, fmt.Errorf("compliance: decode snapshot framework: %w", err)
	}
	return DatedStatus{On: on, Framework: fw}, nil
}

// ControlPeriod is how one control fared across the recorded days of a
// period.
type ControlPeriod struct {
	Ref string
	// Recorded is how many daily snapshots in the period include the
	// control; the rest are counted by the status they recorded.
	Recorded, Satisfied, Gaps, Manual, Unknown int
	// First and Last are the first and last recorded days. Zero when
	// Recorded is zero.
	First, Last time.Time
}

// Periods folds the history into one ControlPeriod per control ref.
func Periods(history []DatedStatus) map[string]ControlPeriod {
	out := map[string]ControlPeriod{}
	for _, day := range history {
		for _, c := range day.Framework.Controls {
			p := out[c.Ref]
			p.Ref = c.Ref
			p.Recorded++
			switch c.Status {
			case StatusSatisfied:
				p.Satisfied++
			case StatusGap:
				p.Gaps++
			case StatusManual:
				p.Manual++
			default:
				p.Unknown++
			}
			if p.First.IsZero() || day.On.Before(p.First) {
				p.First = day.On
			}
			if day.On.After(p.Last) {
				p.Last = day.On
			}
			out[c.Ref] = p
		}
	}
	return out
}

const packDate = "2 January 2006"

// PackPDF writes one framework's report pack.
func PackPDF(w io.Writer, in PackInput) error {
	b := newPDFBuilder()
	fw := in.Framework
	periods := Periods(in.History)
	period := fmt.Sprintf("%s to %s", in.From.UTC().Format(packDate), in.To.UTC().Format(packDate))

	// --- Cover page.
	b.y -= 120
	b.addLine(pdfLine{text: "Compliance report pack", font: fontBold, size: 24, gapAfter: 14})
	b.addLine(pdfLine{text: fw.Name, font: fontBold, size: 15, gapAfter: 4})
	b.addLine(pdfLine{text: fw.Authority, font: fontRegular, size: 11, gapAfter: 24})
	if in.TenantName != "" {
		b.addLine(pdfLine{text: "Organisation: " + in.TenantName, font: fontRegular, size: 11, gapAfter: 4})
	}
	b.addLine(pdfLine{text: "Period: " + period, font: fontRegular, size: 11, gapAfter: 4})
	b.addLine(pdfLine{
		text: "Generated: " + in.GeneratedAt.UTC().Format("2 January 2006 15:04") + " UTC",
		font: fontRegular, size: 11, gapAfter: 4,
	})
	if in.GeneratedBy != "" {
		b.addLine(pdfLine{text: "Generated by: " + in.GeneratedBy, font: fontRegular, size: 11, gapAfter: 4})
	}
	b.addLine(pdfLine{text: "Produced by DSS ONE", font: fontRegular, size: 11, gapAfter: 28})

	b.addLine(pdfLine{text: "How to read this pack", font: fontBold, size: 12, gapAfter: 4})
	for _, para := range []string{
		"Every status here is measured from the system's own data, not declared. " +
			"\"Evidenced\" means a check ran against live data and the control held. " +
			"\"Gap\" means it ran and the control did not hold. \"Not verifiable by this product\" " +
			"means the control is organisational and nothing here can see it; it is never counted " +
			"as evidenced. \"Could not be checked\" means the check itself failed.",
		"The status shown for each control is as measured when the pack was generated. " +
			"\"Observed over the period\" counts the daily compliance snapshots recorded between " +
			"the period's first and last day, and how many of them found the control evidenced.",
		"Evidence is quoted from the checks' own summaries, which are counts and measurements. " +
			"Anything in them that could identify a person or a record (an email address, a long " +
			"number, an IP address, a PAN) is masked before it is printed.",
	} {
		b.addLine(pdfLine{text: para, font: fontRegular, size: 9.5, gapAfter: 6})
	}

	// --- Summary page.
	b.newPage()
	b.addLine(pdfLine{text: "Summary", font: fontBold, size: 16, gapAfter: 6})
	b.addLine(pdfLine{text: fw.Name + "  -  " + period, font: fontRegular, size: 10, gapAfter: 10})
	b.addLine(pdfLine{
		text: fmt.Sprintf("%d controls: %d evidenced, %d gap(s), %d not verifiable by this product, %d could not be checked.",
			fw.Summary.Total, fw.Summary.Satisfied, fw.Summary.Gaps, fw.Summary.Manual, fw.Summary.Unknown),
		font: fontBold, size: 11, gapAfter: 6,
	})
	days := recordedDays(in.History)
	if days == 0 {
		b.addLine(pdfLine{
			text: "No daily compliance snapshot was recorded in this period, so the statuses below are " +
				"as measured at generation and say nothing about the earlier days of the period.",
			font: fontRegular, size: 9.5, gapAfter: 10,
		})
	} else {
		b.addLine(pdfLine{
			text: fmt.Sprintf("%d daily snapshot(s) were recorded in this period, from %s to %s.",
				days, in.History[0].On.UTC().Format(packDate), in.History[len(in.History)-1].On.UTC().Format(packDate)),
			font: fontRegular, size: 9.5, gapAfter: 10,
		})
	}
	for _, c := range fw.Controls {
		line := fmt.Sprintf("%s  %s  -  %s", c.Ref, c.Title, statusLabel(c.Status))
		if p, ok := periods[c.Ref]; ok && p.Recorded > 0 {
			line += fmt.Sprintf(" (evidenced on %d of %d recorded days)", p.Satisfied, p.Recorded)
		}
		b.addLine(pdfLine{text: line, font: fontRegular, size: 9.5, color: statusColor(c.Status), gapAfter: 2})
	}

	// --- Controls.
	b.newPage()
	b.addLine(pdfLine{text: "Controls", font: fontBold, size: 16, gapAfter: 8})
	for _, c := range fw.Controls {
		b.addLine(pdfLine{text: fmt.Sprintf("%s  %s", c.Ref, c.Title), font: fontBold, size: 11, gapBefore: 8})
		b.addLine(pdfLine{text: c.Requirement, font: fontRegular, size: 9.5})
		b.addLine(pdfLine{
			text: fmt.Sprintf("Status at generation: %s   Severity: %s", statusLabel(c.Status), c.Severity),
			font: fontRegular, size: 9.5, color: statusColor(c.Status),
		})
		b.addLine(pdfLine{text: "Observed over the period: " + observed(periods[c.Ref], in), font: fontRegular, size: 9})
		if len(c.Findings) == 0 {
			b.addLine(pdfLine{text: "Evidence: none -- no check in this product maps to this control.", font: fontRegular, size: 9})
		}
		for _, f := range c.Findings {
			measured := ""
			if !f.MeasuredAt.IsZero() {
				measured = " (measured " + f.MeasuredAt.UTC().Format("2 Jan 2006 15:04") + " UTC)"
			}
			b.addLine(pdfLine{
				text: fmt.Sprintf("Evidence [%s, %s]: %s%s", f.ProbeID, statusLabel(f.Status), MaskEvidence(f.Summary), measured),
				font: fontRegular, size: 9,
			})
		}
		if c.Note != "" {
			b.addLine(pdfLine{text: "Note: " + c.Note, font: fontRegular, size: 9})
		}
		if owner := in.Owners[c.Ref]; owner != "" {
			b.addLine(pdfLine{text: "Owner: " + owner, font: fontRegular, size: 9})
		}
		for _, d := range in.Outside[c.Ref] {
			b.addLine(pdfLine{text: "Outside evidence on file: " + outsideLine(d), font: fontRegular, size: 9})
		}
	}

	return b.write(w)
}

func recordedDays(history []DatedStatus) int {
	seen := map[string]bool{}
	for _, d := range history {
		seen[d.On.UTC().Format(time.DateOnly)] = true
	}
	return len(seen)
}

// observed is the one-line date range for a control.
func observed(p ControlPeriod, in PackInput) string {
	if p.Recorded == 0 {
		return fmt.Sprintf("no daily snapshot recorded this control between %s and %s; "+
			"the status above is as measured at generation only",
			in.From.UTC().Format(packDate), in.To.UTC().Format(packDate))
	}
	s := fmt.Sprintf("%s to %s: evidenced on %d of %d recorded days",
		p.First.UTC().Format(packDate), p.Last.UTC().Format(packDate), p.Satisfied, p.Recorded)
	var rest []string
	if p.Gaps > 0 {
		rest = append(rest, fmt.Sprintf("%d with a gap", p.Gaps))
	}
	if p.Manual > 0 {
		rest = append(rest, fmt.Sprintf("%d not verifiable", p.Manual))
	}
	if p.Unknown > 0 {
		rest = append(rest, fmt.Sprintf("%d could not be checked", p.Unknown))
	}
	if len(rest) > 0 {
		s += " (" + strings.Join(rest, ", ") + ")"
	}
	return s
}

var (
	maskEmail = regexp.MustCompile(`([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})`)
	// Eight or more digits in a run, or grouped the way card and Aadhaar
	// numbers (4-4-4[-4]) and Indian mobile numbers (5-5) are written.
	// Counts in a probe summary are never that long, and a date (4-2-2) is
	// deliberately not matched: a pack is full of them and they identify
	// nobody.
	maskLongNumber = regexp.MustCompile(`\b(?:\d{8,}|\d{4}(?:[ -]\d{4}){2,3}|\d{5}[ -]\d{5})\b`)
	maskPAN        = regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`)
	maskIPv4       = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b`)
)

// MaskEvidence masks anything in an evidence line that could identify a
// person or a record. The probes' summaries are counts and measurements by
// design (probe.go's Finding.Summary), but they do name things -- a SIEM
// destination, a secret, a channel -- and a pack leaves the product, so the
// rule is enforced here at the boundary rather than trusted.
func MaskEvidence(s string) string {
	s = maskEmail.ReplaceAllString(s, "$1***@$2")
	s = maskLongNumber.ReplaceAllStringFunc(s, func(m string) string {
		digits := 0
		for _, r := range m {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		keep := m
		if len(keep) > 4 {
			keep = keep[len(keep)-4:]
		}
		return strings.Repeat("X", max(digits-4, 4)) + keep
	})
	s = maskPAN.ReplaceAllString(s, "XXXXX####X")
	s = maskIPv4.ReplaceAllString(s, "$1.$2.x.x")
	return s
}
