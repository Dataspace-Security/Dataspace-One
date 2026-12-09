package extract

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
)

func zipWith(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("<x/>"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pe builds the smallest MZ/PE header peKind reads.
func pe(dll bool) []byte {
	b := make([]byte, 0x80+24)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3C:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	var ch uint16 = 0x0102
	if dll {
		ch |= 0x2000
	}
	binary.LittleEndian.PutUint16(b[0x80+22:], ch)
	return b
}

func TestTrueTypeNamesWhatTheBytesAre(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"pdf", []byte("%PDF-1.7\n"), "pdf"},
		{"docx", zipWith(t, "[Content_Types].xml", "word/document.xml"), "docx"},
		{"xlsx", zipWith(t, "[Content_Types].xml", "xl/workbook.xml"), "xlsx"},
		{"pptx", zipWith(t, "[Content_Types].xml", "ppt/presentation.xml"), "pptx"},
		{"jar", zipWith(t, "META-INF/MANIFEST.MF", "a/B.class"), "jar"},
		{"plain zip", zipWith(t, "notes.txt"), "zip"},
		{"doc", append([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), utf16le("WordDocument")...), "doc"},
		{"xls", append([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), utf16le("Workbook")...), "xls"},
		{"exe", pe(false), "exe"},
		{"dll", pe(true), "dll"},
		{"bare MZ is not certain", []byte("MZ just text that starts so"), ""},
		{"elf", []byte("\x7fELF\x02\x01\x01"), "elf"},
		{"png", []byte("\x89PNG\r\n\x1a\nrest"), "png"},
		{"jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0}, "jpg"},
		{"text that starts BM", []byte("BMW fleet,1234\nAudi,5678\n"), "text"},
		{"csv", []byte("name,aadhaar\nA,2345 6789 0124\n"), "text"},
		{"gzip", []byte{0x1F, 0x8B, 0x08, 0x00}, "gzip"},
		{"7z", []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4}, "7z"},
		{"sqlite", []byte("SQLite format 3\x00rest"), "sqlite"},
		{"empty", nil, ""},
		{"binary noise", []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}, ""},
	}
	for _, c := range cases {
		got := TrueType(c.data)
		if got != c.want {
			t.Errorf("%s: TrueType = %q, want %q", c.name, got, c.want)
		}
		if got != "" && !KnownTrueType(got) {
			t.Errorf("%s: %q is not in the TrueTypes vocabulary", c.name, got)
		}
	}
}

func TestExtensionMismatchIsTheDisguisedFile(t *testing.T) {
	cases := []struct {
		ext, trueType string
		want          bool
	}{
		{".jpg", "xlsx", true}, // a spreadsheet renamed to a photo
		{".txt", "exe", true},  // a program renamed to a note
		{".pdf", "zip", true},  // an archive renamed to a document
		{".xlsx", "xlsx", false},
		{".XLSX", "xlsx", false},
		{".zip", "docx", false}, // an Office file is a ZIP
		{".xls", "text", false}, // Excel opens a CSV named .xls; that is ordinary
		{".dat", "exe", false},  // an unknown extension claims nothing
		{"", "exe", false},      // nor does no extension
		{".jpg", "", false},     // an unknown type proves nothing
	}
	for _, c := range cases {
		if got := ExtensionMismatch(c.ext, c.trueType); got != c.want {
			t.Errorf("ExtensionMismatch(%q, %q) = %v, want %v", c.ext, c.trueType, got, c.want)
		}
	}
}
