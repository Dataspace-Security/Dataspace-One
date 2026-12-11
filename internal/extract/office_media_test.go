package extract

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestOfficeImagesExtractsAndCountsTotal(t *testing.T) {
	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0}
	jpg := []byte{0xff, 0xd8, 0xff, 0xe0, 0, 16, 'J', 'F', 'I', 'F', 0, 1}
	gif := []byte{'G', 'I', 'F', '8', '9', 'a', 1, 0, 1, 0, 0, 0}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("word/document.xml", []byte("<w:document/>"))
	write("word/media/image1.png", png)
	write("word/media/image2.jpg", append(jpg, make([]byte, 32)...))
	write("ppt/media/slide1.gif", gif)
	write("word/media/notanimage.bin", []byte("plain text not an image"))
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	imgs, total := officeImages(buf.Bytes(), 2, 1024)
	if total != 3 {
		t.Fatalf("total = %d, want 3", total)
	}
	if len(imgs) != 2 {
		t.Fatalf("len(imgs) = %d, want 2", len(imgs))
	}
	if imgs[0].ext != ".jpg" {
		t.Fatalf("expected largest image (.jpg) first, got %s", imgs[0].ext)
	}
}

func TestIsOfficeKind(t *testing.T) {
	for _, k := range []string{"docx", "xlsx", "pptx", "odf"} {
		if !isOfficeKind(k) {
			t.Errorf("isOfficeKind(%q) = false, want true", k)
		}
	}
	for _, k := range []string{"pdf", "zip", "txt", ""} {
		if isOfficeKind(k) {
			t.Errorf("isOfficeKind(%q) = true, want false", k)
		}
	}
}
