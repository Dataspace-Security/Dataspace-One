package extract

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
)

// pdfBuilder writes a minimal PDF the way real producers lay one out:
// numbered objects, deflated streams, Type0 fonts whose glyph codes only mean
// something through a ToUnicode map. No xref table: Text finds objects by
// scanning, as it must for files whose xref is damaged.
type pdfBuilder struct {
	b    bytes.Buffer
	next int
}

func newPDF() *pdfBuilder {
	p := &pdfBuilder{next: 1}
	p.b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	return p
}

func deflate(s string) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write([]byte(s))
	w.Close()
	return buf.Bytes()
}

// obj writes a dictionary object and returns its number.
func (p *pdfBuilder) obj(dict string) int {
	n := p.next
	p.next++
	fmt.Fprintf(&p.b, "%d 0 obj\n%s\nendobj\n", n, dict)
	return n
}

// stream writes a deflated stream object and returns its number.
func (p *pdfBuilder) stream(dict, content string) int {
	n := p.next
	p.next++
	data := deflate(content)
	fmt.Fprintf(&p.b, "%d 0 obj\n<< %s /Filter /FlateDecode /Length %d >>\nstream\n", n, dict, len(data))
	p.b.Write(data)
	p.b.WriteString("\nendstream\nendobj\n")
	return n
}

func (p *pdfBuilder) bytes(trailer string) []byte {
	fmt.Fprintf(&p.b, "trailer\n<< %s >>\n%%%%EOF\n", trailer)
	return p.b.Bytes()
}

// hexOf encodes text as two-byte glyph codes: code = rune + 0x100, so the
// raw string is gibberish without the ToUnicode map, as with a real subset.
func hexOf(text string) string {
	var b strings.Builder
	b.WriteByte('<')
	for _, r := range text {
		fmt.Fprintf(&b, "%04X", int(r)+0x100)
	}
	b.WriteByte('>')
	return b.String()
}

// identityCMap maps codes 0x0120..0x017E (printable ASCII + 0x100) back.
const identityCMap = `/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 beginbfrange
<0120> <017E> <0020>
endbfrange
endcmap
end end`

func statementPDF(t *testing.T, objStm bool) []byte {
	t.Helper()
	p := newPDF()
	content := "BT\n/F1 12 Tf\n1 0 0 -1 72 700 Tm\n" + hexOf("Customer: Priya Sharma") + " Tj\n" +
		"260 0 Td " + hexOf("PAN: ABCPS1234K") + " Tj\nET\n" +
		"BT\n/F1 12 Tf\n1 0 0 -1 72 680 Tm\n[" + hexOf("Card 4111 1111") + " -40 " + hexOf(" 1111 1111") + "] TJ\nET\n" +
		"BT\n/F2 10 Tf\n72 660 Td\n(IFSC HDFC0001234) Tj\n0 -14 Td\n(Account No 50100234567890) Tj\nET\n"
	contents := p.stream("", content)
	cmap := p.stream("", identityCMap)
	var font1, font2 int
	if objStm {
		// Fonts inside a compressed object stream, as Word and newer
		// producers write them.
		font1, font2 = p.next, p.next+1
		p.next += 2
		f1 := fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /AAAAAA+Arial /Encoding /Identity-H /ToUnicode %d 0 R >>", cmap)
		f2 := "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
		header := fmt.Sprintf("%d 0 %d %d ", font1, font2, len(f1)+1)
		p.stream(fmt.Sprintf("/Type /ObjStm /N 2 /First %d", len(header)), header+f1+"\n"+f2)
	} else {
		font1 = p.obj(fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /AAAAAA+Arial /Encoding /Identity-H /ToUnicode %d 0 R >>", cmap))
		font2 = p.obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	}
	pages := p.next + 1
	page := p.obj(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>",
		pages, font1, font2, contents))
	p.obj(fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1 >>", page))
	catalog := p.obj(fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pages))
	return p.bytes(fmt.Sprintf("/Root %d 0 R", catalog))
}

func TestAPDFReadsAsItsText(t *testing.T) {
	for _, objStm := range []bool{false, true} {
		doc := statementPDF(t, objStm)
		if bytes.Contains(doc, []byte("ABCPS1234K")) {
			t.Fatal("fixture: the PAN should only exist as glyph codes")
		}
		r, ok := Text(doc, 1<<20)
		if !ok || r.Kind != "pdf" {
			t.Fatalf("objStm=%v: ok %v kind %q, want a pdf", objStm, ok, r.Kind)
		}
		for _, want := range []string{
			"Customer: Priya Sharma", "PAN: ABCPS1234K",
			"Card 4111 1111 1111 1111", "IFSC HDFC0001234", "Account No 50100234567890",
		} {
			if !strings.Contains(r.Text, want) {
				t.Errorf("objStm=%v: text lacks %q:\n%s", objStm, want, r.Text)
			}
		}
		// Runs on one baseline stay on one line; a move down starts another.
		if !strings.Contains(r.Text, "Priya Sharma PAN:") {
			t.Errorf("objStm=%v: two runs on one line were split or glued:\n%q", objStm, r.Text)
		}
		if strings.Contains(r.Text, "HDFC0001234 Account") {
			t.Errorf("objStm=%v: a line break was lost:\n%q", objStm, r.Text)
		}
	}
}

// An encrypted PDF's content cannot be read without the password; that it
// is encrypted is reported, the same as a protected Office file.
func TestAnEncryptedPDFIsReported(t *testing.T) {
	p := newPDF()
	p.obj("<< /Type /Catalog >>")
	enc := p.obj("<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>")
	doc := p.bytes(fmt.Sprintf("/Root 1 0 R /Encrypt %d 0 R", enc))
	r, ok := Text(doc, 1<<20)
	if !ok || !r.Encrypted || r.Kind != "pdf" {
		t.Errorf("ok %v encrypted %v kind %q, want an encrypted pdf", ok, r.Encrypted, r.Kind)
	}
}

// A stream that inflates far past the budget stops at it.
func TestAPDFBombStopsAtTheBudget(t *testing.T) {
	p := newPDF()
	contents := p.stream("", "BT /F1 10 Tf 72 700 Td ("+strings.Repeat("A", 2<<20)+") Tj ET")
	font := p.obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	page := p.obj(fmt.Sprintf("<< /Type /Page /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>", font, contents))
	doc := p.bytes(fmt.Sprintf("/Root %d 0 R", page))
	r, ok := Text(doc, 64<<10)
	if !ok {
		t.Fatal("not read")
	}
	if len(r.Text) > 64<<10 || !r.Truncated {
		t.Errorf("extracted %d bytes, truncated %v; want at most the 64 KiB budget, marked", len(r.Text), r.Truncated)
	}
}

func TestADamagedPDFFallsBackQuietly(t *testing.T) {
	r, ok := Text([]byte("%PDF-1.4\nthis is not really a pdf"), 1<<20)
	if ok && r.Text != "" {
		t.Errorf("a damaged pdf produced text %q", r.Text)
	}
}
