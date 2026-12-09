package extract

import (
	"bytes"
	"testing"
)

// The extractors read whatever a user saves, downloads or plugs in, inside the
// root agent: a crash, a hang or an unbounded allocation on a crafted file is a
// denial of service against the decision loop. These fuzzers feed mutated
// Office, OpenDocument, ZIP, PDF and image bytes through every entry point and
// assert only what must hold for any input: no panic, and output within the
// caller's budget.
//
// CI runs each for two minutes (ci.yml, "Fuzz"). A deeper hunt:
//
//	go test -run='^$' -fuzz=FuzzText -fuzztime=30m ./internal/extract/

const fuzzLimit = 64 << 10

func seedContainers(f *testing.F) {
	t := &testing.T{}
	f.Add(zipOf(t, "[Content_Types].xml", ctypes,
		"word/document.xml", `<w:document><w:body><w:p><w:r><w:t>PAN ABCPS1234K</w:t></w:r></w:p></w:body></w:document>`))
	f.Add(zipOf(t, "[Content_Types].xml", ctypes,
		"xl/sharedStrings.xml", `<sst><si><t>4111 1111 1111 1111</t></si></sst>`,
		"xl/worksheets/sheet1.xml", `<worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>`))
	f.Add(zipOf(t, "mimetype", "application/vnd.oasis.opendocument.text",
		"content.xml", `<office:document-content><text:p>secret</text:p></office:document-content>`))
	inner := zipOf(t, "a.txt", "nested account 50100234567890")
	f.Add(zipOf(t, "inner.zip", string(inner), "b.csv", "x,y\n1,2\n"))
	f.Add(statementPDF(t, false))
	f.Add(statementPDF(t, true))
	f.Add(imagePDF("/DCTDecode", "/ColorSpace /DeviceGray /BitsPerComponent 8", []byte{0xFF, 0xD8, 0xFF, 0xD9}))
	f.Add(imagePDF("/CCITTFaxDecode", "/DecodeParms << /K -1 /Columns 4 >>", []byte{0, 1, 2, 3}))
	f.Add(append(append([]byte{}, oleMagic...), encPackage...))
	f.Add([]byte("%PDF-1.7\n1 0 obj << /Encrypt 2 0 R >> endobj"))
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte("plain text, not a container"))
}

// FuzzText drives the whole container path: ZIP and Office members, nested
// archives, OLE, and the PDF object, stream, font and CMap readers.
func FuzzText(f *testing.F) {
	seedContainers(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, ok := Text(data, fuzzLimit)
		if !ok {
			return
		}
		// The budget is the text the caller asked for; a line break or a
		// member header may run slightly past it, never far.
		if len(r.Text) > fuzzLimit+4096 {
			t.Fatalf("text %d bytes over a %d budget", len(r.Text), fuzzLimit)
		}
		_ = IsContainer(data)
		_ = IsEncrypted(data)
	})
}

// FuzzPDFImages drives the image extraction the OCR path uses, including the
// fax-to-TIFF wrapper, whose sizes come straight from the file.
func FuzzPDFImages(f *testing.F) {
	seedContainers(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		if !bytes.HasPrefix(data, pdfMagic) {
			return
		}
		const maxBytes = 1 << 20
		imgs := pdfImages(data, 4, maxBytes)
		if len(imgs) > 4 {
			t.Fatalf("%d images over a cap of 4", len(imgs))
		}
		for _, im := range imgs {
			// A fax image is wrapped in a TIFF header and tags; the
			// payload itself stays within the cap.
			if len(im.data) > maxBytes+4096 {
				t.Fatalf("image %d bytes over a %d cap", len(im.data), maxBytes)
			}
		}
	})
}

// FuzzSniffers drives the cheap checks that run on every file: image kind,
// disguised-extension and looks-like-text.
func FuzzSniffers(f *testing.F) {
	seedContainers(f)
	f.Add([]byte("\x89PNG\r\n\x1a\n"))
	f.Add([]byte("II*\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ImageKind(data)
		_ = LooksLikeText(data)
		for _, ext := range []string{".txt", ".docx", ".pdf", ".jpg", ".csv"} {
			_ = DisguisedHead(ext, data)
		}
	})
}
