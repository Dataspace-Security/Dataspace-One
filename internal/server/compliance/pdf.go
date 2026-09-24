package compliance

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"
)

// PDF writes the evaluation as a document, one auditor can hand upward or
// attach to an email, rather than a spreadsheet only a GRC tool can open. Same
// underlying data as CSV -- one row per control, evidence included rather than
// dropped -- laid out as prose instead of columns, because a document is what
// "PDF export" was ever asked for.
//
// Hand-rolled rather than a library dependency: this codebase states its
// eight-direct-dependency count repeatedly and deliberately
// (docs/adr/0009-build-integrity.md and 11-platform-deployment.md's own
// KMS-backend entry both give the same reason -- fewer things to vendor, scan,
// and get change-board approval for in a bank's private edition), and a report
// that is a title, a table of plain-text findings, and page numbers is well
// within what the bare PDF object model supports without a rendering engine.
// No embedded fonts either: Helvetica and Helvetica-Bold are two of the
// fourteen standard PDF fonts every conforming reader already carries.
func PDF(w io.Writer, frameworks []FrameworkStatus, generatedAt time.Time, tenantName string) error {
	b := newPDFBuilder()

	b.addLine(pdfLine{text: "Compliance evidence report", font: fontBold, size: 18, gapAfter: 6})
	subtitle := fmt.Sprintf("Generated %s UTC", generatedAt.UTC().Format("2 January 2006 15:04"))
	if tenantName != "" {
		subtitle = tenantName + "  -  " + subtitle
	}
	b.addLine(pdfLine{text: subtitle, font: fontRegular, size: 10, gapAfter: 16})

	for _, fw := range frameworks {
		header := fmt.Sprintf("%s (%s)", fw.Name, fw.Authority)
		b.addLine(pdfLine{text: header, font: fontBold, size: 13, gapBefore: 10, gapAfter: 2})
		summary := fmt.Sprintf("%d evidenced, %d gap(s), %d not verifiable by this product, %d could not be checked -- %d total",
			fw.Summary.Satisfied, fw.Summary.Gaps, fw.Summary.Manual, fw.Summary.Unknown, fw.Summary.Total)
		b.addLine(pdfLine{text: summary, font: fontItalicish, size: 9, gapAfter: 8})

		for _, c := range fw.Controls {
			b.addLine(pdfLine{text: fmt.Sprintf("%s  %s", c.Ref, c.Title), font: fontBold, size: 10.5, gapBefore: 4})
			b.addLine(pdfLine{text: c.Requirement, font: fontRegular, size: 9.5})
			b.addLine(pdfLine{
				text: fmt.Sprintf("Status: %s   Severity: %s", statusLabel(c.Status), c.Severity),
				font: fontRegular, size: 9.5, color: statusColor(c.Status),
			})
			if ev := evidenceColumn(c); ev != "" {
				b.addLine(pdfLine{text: "Evidence: " + ev, font: fontRegular, size: 9})
			}
			if measured := measuredColumn(c, generatedAt); measured != "" {
				b.addLine(pdfLine{text: "Measured: " + measured, font: fontRegular, size: 9})
			}
			if c.Note != "" {
				b.addLine(pdfLine{text: "Note: " + c.Note, font: fontRegular, size: 9})
			}
		}
	}

	return b.write(w)
}

// statusColor gives a gap a visibly different colour from an evidenced
// control on the printed page -- the same reason the console renders these as
// coloured badges rather than plain text, carried into the document an
// auditor takes away from the console.
func statusColor(s Status) [3]float64 {
	switch s {
	case StatusSatisfied:
		return [3]float64{0, 0.45, 0.2}
	case StatusGap:
		return [3]float64{0.7, 0.1, 0.1}
	default:
		return [3]float64{0.35, 0.35, 0.35}
	}
}

// --- Minimal PDF object model below. Just enough of the spec (ISO 32000-1)
// to emit a valid, multi-page, Helvetica-only text document: a catalog, a
// page tree, two Type1 font resources, and one content stream per page built
// from absolute-positioned Tj text-showing operators. No compression, no
// embedded fonts, no images -- a compliance report is prose, not a layout
// engine's test case.

const (
	fontRegular   = "F1"
	fontBold      = "F2"
	fontItalicish = "F1" // no italic resource; rendered in the regular face
)

const (
	pageWidth    = 612.0 // US Letter, points
	pageHeight   = 792.0
	marginLeft   = 54.0
	marginRight  = 54.0
	marginTop    = 54.0
	marginBottom = 54.0
	contentWidth = pageWidth - marginLeft - marginRight
)

// pdfLine is one paragraph of the report, laid out and wrapped independently
// of every other -- there is no shared text flow to reason about, which is
// what keeps pagination a single linear pass.
type pdfLine struct {
	text      string
	font      string
	size      float64
	color     [3]float64 // zero value is black, which is what every line but a status line wants
	gapBefore float64
	gapAfter  float64
}

type renderedLine struct {
	text  string
	font  string
	size  float64
	color [3]float64
	y     float64
}

type pdfBuilder struct {
	pages   [][]renderedLine
	current []renderedLine
	y       float64
}

func newPDFBuilder() *pdfBuilder {
	return &pdfBuilder{y: pageHeight - marginTop}
}

func (b *pdfBuilder) newPage() {
	b.pages = append(b.pages, b.current)
	b.current = nil
	b.y = pageHeight - marginTop
}

// addLine wraps text to contentWidth, splitting it across as many physical
// lines as needed, and starts a fresh page whenever the next physical line
// would land below the bottom margin -- so a control's evidence text is never
// clipped, only ever pushed onto the page after.
func (b *pdfBuilder) addLine(l pdfLine) {
	leading := l.size * 1.28
	wrapped := wrapText(sanitizePDFText(l.text), contentWidth, l.size, l.font == fontBold)
	if len(wrapped) == 0 {
		wrapped = []string{""}
	}

	b.y -= l.gapBefore
	for _, physical := range wrapped {
		if b.y-leading < marginBottom {
			b.newPage()
		}
		b.current = append(b.current, renderedLine{
			text: physical, font: l.font, size: l.size, color: l.color, y: b.y,
		})
		b.y -= leading
	}
	b.y -= l.gapAfter
}

func (b *pdfBuilder) write(w io.Writer) error {
	if b.current != nil || len(b.pages) == 0 {
		b.pages = append(b.pages, b.current)
	}
	total := len(b.pages)

	var objs [][]byte
	// 1: catalog, 2: pages, 3: Helvetica, 4: Helvetica-Bold.
	pagesObjNum := 2
	var kids []string
	pageObjNums := make([]int, total)
	streamObjNums := make([]int, total)
	next := 5
	for i := range b.pages {
		pageObjNums[i] = next
		next++
		streamObjNums[i] = next
		next++
	}
	for i := range pageObjNums {
		kids = append(kids, fmt.Sprintf("%d 0 R", pageObjNums[i]))
	}

	objs = append(objs, []byte(fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pagesObjNum)))
	objs = append(objs, []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>",
		strings.Join(kids, " "), total)))
	objs = append(objs, []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"))
	objs = append(objs, []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"))

	for i, page := range b.pages {
		footer := fmt.Sprintf("Page %d of %d", i+1, total)
		page = append(page, renderedLine{text: footer, font: fontRegular, size: 8, y: marginBottom - 22})

		content := renderContentStream(page)
		objs = append(objs, []byte(fmt.Sprintf(
			"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %g %g] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			pagesObjNum, pageWidth, pageHeight, streamObjNums[i])))
		objs = append(objs, []byte(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)))
	}

	return writePDF(w, objs)
}

// renderContentStream draws each physical line in its own BT/ET block with an
// absolute text matrix, rather than accumulating Td offsets -- simpler to get
// right, and a report-sized content stream (at most a few hundred lines) does
// not need the byte savings relative positioning would buy.
func renderContentStream(lines []renderedLine) string {
	var buf bytes.Buffer
	for _, l := range lines {
		if l.text == "" {
			continue
		}
		fmt.Fprintf(&buf, "%g %g %g rg\n", l.color[0], l.color[1], l.color[2])
		fmt.Fprintf(&buf, "BT\n/%s %g Tf\n1 0 0 1 %g %g Tm\n(%s) Tj\nET\n",
			l.font, l.size, marginLeft, l.y, escapePDFString(l.text))
	}
	return buf.String()
}

// writePDF serialises a flat object list (1-indexed) into a well-formed PDF
// file: header, each object with its recorded byte offset, a cross-reference
// table, and a trailer naming the catalog -- the minimum ISO 32000-1 requires
// a conforming reader to open the file at all.
func writePDF(w io.Writer, objs [][]byte) error {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

	offsets := make([]int, len(objs)+1) // 1-indexed; offsets[0] unused
	for i, obj := range objs {
		offsets[i+1] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}

	xrefStart := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objs)+1)
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF",
		len(objs)+1, xrefStart)

	_, err := w.Write(buf.Bytes())
	return err
}

// sanitizePDFText keeps this document inside PDFDocEncoding's safe range.
// Every string this package ever hands it is our own: control titles,
// requirements and evidence summaries from the catalogue and the probes that
// populate Finding.Summary. None of that is user-authored free text today, but
// a probe or a future catalogue entry that starts including one (an incident
// note, a device name) should degrade to a "?" per character rather than
// produce a malformed content stream or a string a reader mis-decodes.
func sanitizePDFText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r > 0x7e {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// escapePDFString backslash-escapes the three characters PDF's literal
// string syntax -- "(...)" -- treats specially. Input is always
// sanitizePDFText's output first, so this only ever sees printable ASCII.
func escapePDFString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `(`, `\(`)
	s = strings.ReplaceAll(s, `)`, `\)`)
	return s
}

// helveticaWidths and helveticaBoldWidths are the standard Adobe AFM advance
// widths (per 1000 em) for the printable ASCII range 32-126, the same
// metrics every PDF reader already has built in for these two base-14
// fonts. Indexed by (rune - 0x20). An earlier version of this function
// estimated width by character class instead of a real table -- close
// enough for most letters, but wrong in exactly the direction that matters
// for a handful of common ones (widths in the 78-line comment above this
// one turned out to be genuine underestimates for '@', '%', '&', and
// several capitals), which let wrapText pack more characters onto a line
// than Helvetica's own metrics fit, overrunning the page margin in a real
// reader. A real, per-font table is the only way to actually guarantee the
// bound wrapText exists to enforce.
var helveticaWidths = [94]int{
	278, 355, 556, 556, 889, 667, 191, 333, 333, 389, // ! " # $ % & ' ( ) *
	584, 278, 333, 278, 278, 556, 556, 556, 556, 556, // + , - . / 0 1 2 3 4
	556, 556, 556, 556, 556, 278, 278, 584, 584, 584, // 5 6 7 8 9 : ; < = >
	556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, // ? @ A B C D E F G H
	278, 500, 667, 556, 833, 722, 778, 667, 778, 722, // I J K L M N O P Q R
	667, 611, 722, 667, 944, 667, 667, 611, 278, 278, // S T U V W X Y Z [ \
	278, 469, 556, 333, 556, 556, 500, 556, 556, 278, // ] ^ _ ` a b c d e f
	556, 556, 222, 222, 500, 222, 833, 556, 556, 556, // g h i j k l m n o p
	556, 333, 500, 278, 556, 500, 722, 500, 500, 500, // q r s t u v w x y z
	334, 260, 334, 584, // { | } ~
}

var helveticaBoldWidths = [94]int{
	333, 474, 556, 556, 889, 722, 238, 333, 333, 389, // ! " # $ % & ' ( ) *
	584, 278, 333, 278, 278, 556, 556, 556, 556, 556, // + , - . / 0 1 2 3 4
	556, 556, 556, 556, 556, 333, 333, 584, 584, 584, // 5 6 7 8 9 : ; < = >
	611, 975, 722, 722, 722, 722, 667, 611, 778, 722, // ? @ A B C D E F G H
	278, 556, 722, 611, 833, 722, 778, 667, 778, 722, // I J K L M N O P Q R
	667, 611, 722, 667, 944, 667, 667, 611, 333, 278, // S T U V W X Y Z [ \
	333, 584, 556, 333, 556, 611, 556, 611, 556, 333, // ] ^ _ ` a b c d e f
	611, 611, 278, 278, 556, 278, 889, 611, 611, 611, // g h i j k l m n o p
	611, 389, 556, 333, 611, 556, 778, 556, 556, 500, // q r s t u v w x y z
	389, 280, 389, 584, // { | } ~
}

// space is the widest genuinely common cause of a systematic wrap error, so
// it gets its own guard: the space character (0x20) sits one below the
// tables above, which are indexed from '!' (0x21).
const spaceWidthPer1000 = 278

// charWidth returns r's advance width in Helvetica (bold or regular) as a
// fraction of the font size, from the real AFM tables above. Anything
// outside the printable-ASCII range the tables cover -- which
// sanitizePDFText has already reduced every string to before wrapText ever
// sees it -- falls back to a deliberately generous 0.9, wider than any
// glyph in either table, so an unmapped rune is over-, never under-,
// estimated.
func charWidth(r rune, bold bool) float64 {
	if r == ' ' {
		return spaceWidthPer1000 / 1000.0
	}
	if r >= '!' && r <= '~' {
		idx := r - '!'
		if bold {
			return float64(helveticaBoldWidths[idx]) / 1000.0
		}
		return float64(helveticaWidths[idx]) / 1000.0
	}
	return 0.9
}

func textWidth(s string, size float64, bold bool) float64 {
	var w float64
	for _, r := range s {
		w += charWidth(r, bold) * size
	}
	return w
}

// wrapText breaks s into lines no wider than maxWidth at word boundaries,
// falling back to a hard character break only for a single word that alone
// exceeds the width (a long identifier or URL with nowhere to break). bold
// selects which of the two AFM tables charWidth measures against -- a bold
// heading wraps at a narrower effective width than body text of the same
// size, and measuring it against the regular table would let it overrun.
func wrapText(s string, maxWidth, size float64, bold bool) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}

	var lines []string
	var cur strings.Builder
	curWidth := 0.0
	spaceWidth := charWidth(' ', bold) * size

	flush := func() {
		if cur.Len() > 0 {
			lines = append(lines, cur.String())
			cur.Reset()
			curWidth = 0
		}
	}

	for _, word := range words {
		ww := textWidth(word, size, bold)
		if ww > maxWidth {
			flush()
			lines = append(lines, breakLongWord(word, maxWidth, size, bold)...)
			continue
		}
		extra := ww
		if cur.Len() > 0 {
			extra += spaceWidth
		}
		if curWidth+extra > maxWidth && cur.Len() > 0 {
			flush()
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
			curWidth += spaceWidth
		}
		cur.WriteString(word)
		curWidth += ww
	}
	flush()
	return lines
}

// breakLongWord hard-splits a single overlong token by rune so it still fits
// the page rather than being silently clipped by the renderer.
func breakLongWord(word string, maxWidth, size float64, bold bool) []string {
	var out []string
	var cur strings.Builder
	curWidth := 0.0
	for _, r := range word {
		rw := charWidth(r, bold) * size
		if curWidth+rw > maxWidth && cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			curWidth = 0
		}
		cur.WriteRune(r)
		curWidth += rw
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
