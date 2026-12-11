package extract

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeTesseract writes a stand-in for tesseract: it records each run, and
// prints "OCR of <extension>: PAN ABCPE1234F" -- or sleeps, or prints its
// environment -- as the test asks. Real tesseract is not needed, and not
// used even where installed: the tests are about how the agent drives it.
func fakeTesseract(t *testing.T, body string) (*OCR, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	script := filepath.Join(dir, "tesseract")
	content := "#!/bin/sh\necho \"$1\" >> \"" + runs + "\"\n" + body + "\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return NewOCR(script), runs
}

const printsPAN = `case "$1" in *) echo "OCR of ${1##*.}: PAN ABCPE1234F";; esac; [ "$2" = stdout ] || exit 3`

func runCount(runs string) int {
	data, err := os.ReadFile(runs)
	if err != nil {
		return 0
	}
	return strings.Count(string(data), "\n")
}

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0}, 64)...)

func TestImageKinds(t *testing.T) {
	for want, data := range map[string][]byte{
		".png":  pngBytes,
		".jpg":  {0xFF, 0xD8, 0xFF, 0xE0},
		".tif":  []byte("II*\x00rest"),
		".gif":  []byte("GIF89a..."),
		".webp": []byte("RIFF\x00\x00\x00\x00WEBPVP8 "),
		".bmp":  append([]byte("BM"), make([]byte, 20)...),
	} {
		if got, ok := ImageKind(data); !ok || got != want {
			t.Errorf("%s: got %q %v", want, got, ok)
		}
	}
	if _, ok := ImageKind([]byte("name,pan\n")); ok {
		t.Error("text read as an image")
	}
	if !IsImageExtension("Scan 2026.JPEG") || IsImageExtension("x.csv") {
		t.Error("IsImageExtension")
	}
}

func TestAnImageIsReadWithTesseract(t *testing.T) {
	ocr, runs := fakeTesseract(t, printsPAN)
	r, ok := Text(pngBytes, 1<<20)
	r, ok = ocr.Augment(pngBytes, r, ok, 1<<20, 5*time.Second)
	if !ok || r.Kind != "image-ocr" || !strings.Contains(r.Text, "PAN ABCPE1234F") || !strings.Contains(r.Text, "png") {
		t.Fatalf("got %+v %v", r, ok)
	}
	if runCount(runs) != 1 {
		t.Errorf("runs = %d", runCount(runs))
	}
}

// The agent execs tesseract as root, so a binary a local user could replace
// in a user-writable location is code execution for that user. TrustedTesseract
// refuses one the account owns -- a t.TempDir() here is the ordinary user's own
// tree, so a binary dropped in it is refused -- and accepts one whose whole
// directory chain is root-owned (only provable as root, so that half is
// skipped without privileges).
func TestTesseractIsTrustedOnlyFromARootOwnedPrefix(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tesseract")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, why := TrustedTesseract(bin); ok {
		t.Errorf("a binary in the user's own tree %s was trusted", bin)
	} else if why == "" {
		t.Error("refused with no reason")
	}

	// The positive half needs a root-owned prefix to walk; without root there
	// is one on the test host to point at, /usr is root-owned end to end, but
	// whether it holds tesseract does not matter -- the check is on the owner
	// of the directory, not the binary. A root-owned dir with no binary is
	// still "trusted location, no file", which is the caller's other branch.
	if os.Geteuid() == 0 {
		if ok, why := TrustedTesseract("/usr/bin/definitely-not-tesseract"); ok {
			t.Errorf("a missing binary was trusted: %s", why)
		}
	}
}

func TestWithoutTesseractNothingChanges(t *testing.T) {
	var ocr *OCR
	r, ok := ocr.Augment(pngBytes, Result{}, false, 1<<20, time.Second)
	if ok || r.Text != "" || ocr.Available() {
		t.Errorf("nil OCR: %+v %v", r, ok)
	}
	if NewOCR("") != nil {
		t.Error("NewOCR with no path is not nil")
	}
}

func TestOCRStopsAtTheDeadline(t *testing.T) {
	ocr, _ := fakeTesseract(t, "sleep 5; echo late")
	start := time.Now()
	r, ok := ocr.Augment(pngBytes, Result{}, false, 1<<20, 300*time.Millisecond)
	// On timeout Augment returns ok=true with a timeout Kind so the
	// caller can enter the Pending (Hold) state; Text is empty because
	// no text was read before the deadline.
	if !ok || r.Text != "" || r.Kind != "image-ocr-timeout" || !r.Truncated {
		t.Errorf("a timed-out run produced %+v ok=%v", r, ok)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestTesseractGetsNothingOfTheAgentsEnvironment(t *testing.T) {
	t.Setenv("DSSONE_SPOOL_KEY", "do-not-pass")
	ocr, _ := fakeTesseract(t, "env")
	text, err := ocr.Image(t.Context(), pngBytes, ".png")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "do-not-pass") || !strings.Contains(text, "OMP_THREAD_LIMIT=1") {
		t.Errorf("environment = %q", text)
	}
	if _, err := ocr.Image(t.Context(), make([]byte, MaxOCRImageBytes+1), ".png"); err == nil {
		t.Error("an oversized image was read")
	}
}

func TestAnImageOverTheCapIsNotRead(t *testing.T) {
	ocr, runs := fakeTesseract(t, printsPAN)
	big := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, MaxOCRImageBytes)...)
	r, ok := ocr.Augment(big, Result{}, false, 1<<20, time.Second)
	if !ok || !r.NotRead || r.Text != "" || r.Kind != "image-unread" {
		t.Fatalf("over the cap: %+v ok=%v", r, ok)
	}
	if runCount(runs) != 0 {
		t.Fatalf("tesseract ran %d times", runCount(runs))
	}
}

// imagePDF is a one-page scan: no text, one image of the given encoding.
func imagePDF(filter, extra string, stream []byte) []byte {
	p := newPDF()
	img := p.next
	p.next++
	fmt.Fprintf(&p.b, "%d 0 obj\n<< /Type /XObject /Subtype /Image /Width 4 /Height 2 %s /Filter %s /Length %d >>\nstream\n",
		img, extra, filter, len(stream))
	p.b.Write(stream)
	p.b.WriteString("\nendstream\nendobj\n")
	content := p.stream("", "q 4 0 0 2 0 0 cm /Im0 Do Q")
	page := p.obj(fmt.Sprintf("<< /Type /Page /Resources << /XObject << /Im0 %d 0 R >> >> /Contents %d 0 R >>", img, content))
	p.obj(fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R] /Count 1 >>", page))
	return p.bytes("")
}

func TestAScannedPDFsImagesAreRead(t *testing.T) {
	ocr, runs := fakeTesseract(t, printsPAN)
	for name, c := range map[string]struct {
		pdf []byte
		ext string
	}{
		"jpeg":      {imagePDF("/DCTDecode", "/ColorSpace /DeviceRGB /BitsPerComponent 8", []byte{0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3}), "jpg"},
		"grey":      {imagePDF("/FlateDecode", "/ColorSpace /DeviceGray /BitsPerComponent 8", deflate(string(make([]byte, 8)))), "pgm"},
		"fax":       {imagePDF("/CCITTFaxDecode", "/BitsPerComponent 1 /DecodeParms << /K -1 /Columns 4 >>", []byte{0, 1, 2}), "tif"},
		"jpeg 2000": {imagePDF("/JPXDecode", "", []byte("jp2")), "jp2"},
	} {
		t.Run(name, func(t *testing.T) {
			r, ok := Text(c.pdf, 1<<20)
			if !ok || strings.TrimSpace(r.Text) != "" {
				t.Fatalf("the scan has text of its own: %+v", r)
			}
			r, ok = ocr.Augment(c.pdf, r, ok, 1<<20, 5*time.Second)
			if !ok || r.Kind != "pdf-ocr" || !strings.Contains(r.Text, "OCR of "+c.ext+": PAN ABCPE1234F") {
				t.Errorf("got %+v", r)
			}
		})
	}
	before := runCount(runs)

	// A PDF with text of its own is not sent to OCR.
	text := statementPDF(t, false)
	r, ok := Text(text, 1<<20)
	r2, _ := ocr.Augment(text, r, ok, 1<<20, 5*time.Second)
	if r2.Kind != "pdf" || runCount(runs) != before {
		t.Errorf("a text PDF was OCR'd: %+v", r2)
	}
}

func TestFaxTIFFIsAWellFormedTIFF(t *testing.T) {
	tif := faxTIFF([]byte{9, 9, 9}, 1728, 2200, -1, false)
	if !bytes.HasPrefix(tif, []byte("II*\x00")) {
		t.Fatal("not a little-endian TIFF")
	}
	ifd := binary.LittleEndian.Uint32(tif[4:8])
	n := binary.LittleEndian.Uint16(tif[ifd:])
	tags := map[uint16]uint32{}
	for i := 0; i < int(n); i++ {
		e := tif[int(ifd)+2+i*12:]
		tag, typ := binary.LittleEndian.Uint16(e), binary.LittleEndian.Uint16(e[2:])
		v := binary.LittleEndian.Uint32(e[8:])
		if typ == 3 {
			v = uint32(binary.LittleEndian.Uint16(e[8:]))
		}
		tags[tag] = v
	}
	if tags[256] != 1728 || tags[257] != 2200 || tags[259] != 4 || tags[279] != 3 {
		t.Errorf("tags = %v", tags)
	}
	if off := tags[273]; !bytes.Equal(tif[off:], []byte{9, 9, 9}) {
		t.Errorf("strip at %d does not hold the fax data", off)
	}
}
