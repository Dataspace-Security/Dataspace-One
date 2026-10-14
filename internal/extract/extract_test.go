package extract

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// zipOf builds an archive from name -> content pairs, in order.
func zipOf(t *testing.T, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i+1 < len(files); i += 2 {
		f, err := w.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const ctypes = `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`

func TestAWordDocumentReadsAsItsText(t *testing.T) {
	doc := zipOf(t,
		"[Content_Types].xml", ctypes,
		"word/document.xml", `<w:document xmlns:w="w"><w:body>`+
			`<w:p><w:r><w:t>Customer Priya Sharma</w:t></w:r></w:p>`+
			`<w:p><w:r><w:t>Card 4111</w:t></w:r><w:r><w:t xml:space="preserve"> 1111 1111 1111</w:t></w:r></w:p>`+
			`<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Aadhaar</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>2345 6789 0124</w:t></w:r></w:p></w:tc></w:tr></w:tbl>`+
			`</w:body></w:document>`,
		"word/footer1.xml", `<w:ftr xmlns:w="w"><w:p><w:r><w:t>Confidential</w:t></w:r></w:p></w:ftr>`,
	)
	r, ok := Text(doc, 1<<20)
	if !ok || r.Kind != "docx" {
		t.Fatalf("ok %v kind %q, want a docx", ok, r.Kind)
	}
	for _, want := range []string{"Customer Priya Sharma", "Card 4111 1111 1111 1111", "Confidential"} {
		if !strings.Contains(r.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, r.Text)
		}
	}
	// A table row stays on one line: record-level matching (EDM) depends on it.
	if !strings.Contains(r.Text, "Aadhaar\t2345 6789 0124") {
		t.Errorf("a table row was split across lines:\n%q", r.Text)
	}
	// Runs inside one paragraph join; paragraphs do not.
	if strings.Contains(r.Text, "SharmaCard") {
		t.Errorf("two paragraphs ran together:\n%q", r.Text)
	}
}

func TestASpreadsheetKeepsEachRowOnOneLine(t *testing.T) {
	book := zipOf(t,
		"[Content_Types].xml", ctypes,
		"xl/sharedStrings.xml", `<sst><si><t>name</t></si><si><t>pan</t></si><si><t>Priya Sharma</t></si><si><t>ABCPS1234K</t></si></sst>`,
		"xl/worksheets/sheet1.xml", `<worksheet><sheetData>`+
			`<row r="1"><c t="s"><v>0</v></c><c t="s"><v>1</v></c><c><v>7</v></c></row>`+
			`<row r="2"><c t="s"><v>2</v></c><c t="s"><v>3</v></c><c t="inlineStr"><is><t>9876543210</t></is></c></row>`+
			`</sheetData></worksheet>`,
	)
	r, ok := Text(book, 1<<20)
	if !ok || r.Kind != "xlsx" {
		t.Fatalf("ok %v kind %q, want an xlsx", ok, r.Kind)
	}
	if !strings.Contains(r.Text, "Priya Sharma\tABCPS1234K\t9876543210") {
		t.Errorf("shared strings were not resolved into the row:\n%q", r.Text)
	}
	if !strings.Contains(r.Text, "name\tpan\t7") {
		t.Errorf("header row wrong:\n%q", r.Text)
	}
}

func TestSlidesAndOpenDocumentAreRead(t *testing.T) {
	deck := zipOf(t,
		"[Content_Types].xml", ctypes,
		"ppt/slides/slide1.xml", `<p:sld xmlns:a="a" xmlns:p="p"><a:p><a:r><a:t>Q3 customer list</a:t></a:r></a:p></p:sld>`,
	)
	if r, ok := Text(deck, 1<<20); !ok || r.Kind != "pptx" || !strings.Contains(r.Text, "Q3 customer list") {
		t.Errorf("pptx: ok %v kind %q text %q", ok, r.Kind, r.Text)
	}

	odt := zipOf(t,
		"mimetype", "application/vnd.oasis.opendocument.text",
		"content.xml", `<office:document-content xmlns:text="t"><text:p>Patient ABHA 12-3456-7890-1234</text:p></office:document-content>`,
	)
	if r, ok := Text(odt, 1<<20); !ok || r.Kind != "odf" || !strings.Contains(r.Text, "Patient ABHA 12-3456-7890-1234") {
		t.Errorf("odt: ok %v kind %q text %q", ok, r.Kind, r.Text)
	}
}

func TestAZipIsReadMemberByMemberIncludingADocumentInside(t *testing.T) {
	inner := zipOf(t,
		"[Content_Types].xml", ctypes,
		"word/document.xml", `<w:document xmlns:w="w"><w:p><w:r><w:t>PAN ABCPS1234K</w:t></w:r></w:p></w:document>`,
	)
	outer := zipOf(t,
		"export/customers.csv", "name,card\nPriya,4111111111111111\n",
		"export/report.docx", string(inner),
		"export/logo.png", "\x89PNG\r\n\x1a\n\x00\x00binary",
	)
	r, ok := Text(outer, 1<<20)
	if !ok || r.Kind != "zip" {
		t.Fatalf("ok %v kind %q, want a zip", ok, r.Kind)
	}
	for _, want := range []string{"Priya,4111111111111111", "PAN ABCPS1234K"} {
		if !strings.Contains(r.Text, want) {
			t.Errorf("zip text lacks %q:\n%s", want, r.Text)
		}
	}
	if strings.Contains(r.Text, "PNG") {
		t.Errorf("a binary member was read as text:\n%q", r.Text)
	}
	if r.Members != 3 {
		t.Errorf("members = %d, want 3", r.Members)
	}
}

// A small archive that inflates to far more than the inspection budget must
// stop at the budget and say so, not exhaust the endpoint's memory.
func TestAZipBombStopsAtTheBudget(t *testing.T) {
	bomb := zipOf(t, "a.txt", strings.Repeat("A", 4<<20))
	if len(bomb) > 64<<10 {
		t.Fatalf("fixture is %d bytes; it should compress small", len(bomb))
	}
	r, ok := Text(bomb, 256<<10)
	if !ok {
		t.Fatal("not read")
	}
	if len(r.Text) > 256<<10 {
		t.Errorf("extracted %d bytes, past the 256 KiB budget", len(r.Text))
	}
	if !r.Truncated {
		t.Error("a truncated extraction did not say so")
	}
}

func TestDeepNestingStops(t *testing.T) {
	data := zipOf(t, "leaf.txt", "4111111111111111")
	for i := 0; i < 8; i++ {
		data = zipOf(t, "nested.zip", string(data))
	}
	r, ok := Text(data, 1<<20)
	if !ok {
		t.Fatal("not read")
	}
	if strings.Contains(r.Text, "4111111111111111") {
		t.Error("a leaf eight archives deep was reached; nesting must be bounded")
	}
	if !r.Truncated {
		t.Error("stopping at the nesting limit should mark the result truncated")
	}
}

// An encrypted archive member or a password-protected Office file cannot be
// read. That is itself worth knowing -- encrypting before exfiltrating is the
// oldest trick -- so it is reported rather than silently passed over.
func TestEncryptedContentIsReported(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: "secret.txt", Method: zip.Store}
	hdr.Flags |= 0x1 // the "encrypted" bit
	f, err := w.CreateRaw(hdr)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("ciphertext"))
	w.Close()
	if r, ok := Text(buf.Bytes(), 1<<20); !ok || !r.Encrypted {
		t.Errorf("encrypted zip: ok %v encrypted %v", ok, r.Encrypted)
	}

	// A password-protected .docx/.xlsx is an OLE compound file holding an
	// EncryptedPackage stream.
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, make([]byte, 512)...)
	ole = append(ole, []byte("E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e\x00")...)
	if r, ok := Text(ole, 1<<20); !ok || !r.Encrypted || r.Kind != "office-encrypted" {
		t.Errorf("protected office file: ok %v encrypted %v kind %q", ok, r.Encrypted, r.Kind)
	}
}

func TestPlainTextIsNotAContainer(t *testing.T) {
	if _, ok := Text([]byte("name,card\nPriya,4111111111111111\n"), 1<<20); ok {
		t.Error("plain text was treated as a container; it should be scanned as-is")
	}
	if _, ok := Text([]byte("PK\x03\x04 not really a zip"), 1<<20); ok {
		t.Error("a corrupt zip should fall back to scanning the raw bytes")
	}
}

// IsEncrypted is the cheap question a detector asks of a whole file: is
// this a password-protected archive, Office file or PDF?
func TestIsEncrypted(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: "secret.txt", Method: zip.Store}
	hdr.Flags |= 0x1
	f, _ := w.CreateRaw(hdr)
	f.Write([]byte("ciphertext"))
	w.Close()
	ole := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, make([]byte, 64)...)
	ole = append(ole, []byte("E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e\x00")...)
	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 2 0 R >>\n")

	for name, data := range map[string][]byte{"zip": buf.Bytes(), "office": ole, "pdf": pdf} {
		if !IsEncrypted(data) {
			t.Errorf("%s: not reported encrypted", name)
		}
	}
	plainZip := zipOf(t, "a.txt", "hello")
	for name, data := range map[string][]byte{
		"plain zip": plainZip, "text": []byte("hello"),
		"plain pdf": []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"),
	} {
		if IsEncrypted(data) {
			t.Errorf("%s: reported encrypted", name)
		}
	}
}
