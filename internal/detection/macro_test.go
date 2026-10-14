package detection

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// buildOOXMLZip constructs a minimal in-memory zip with the given part
// names, standing in for a real .docm/.xlsm/.pptm the way this package's
// existing detectors stand in for real documents with synthetic text --
// there is no precedent in this package for checked-in binary fixtures, and
// a hand-built zip proves the same thing a real one would without adding one.
func buildOOXMLZip(t *testing.T, parts ...string) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range parts {
		f, err := w.Create(name)
		if err != nil {
			t.Fatalf("create part %q: %v", name, err)
		}
		if _, err := f.Write([]byte("stand-in content")); err != nil {
			t.Fatalf("write part %q: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.String()
}

func TestMacroDetectorFindsAVBAProject(t *testing.T) {
	for _, part := range []string{"word/vbaProject.bin", "xl/vbaProject.bin", "ppt/vbaProject.bin"} {
		t.Run(part, func(t *testing.T) {
			doc := buildOOXMLZip(t, "[Content_Types].xml", "word/document.xml", part)
			matches := macroDetector{}.Find(doc)
			if len(matches) != 1 {
				t.Fatalf("Find on a document carrying %s = %d matches, want 1", part, len(matches))
			}
			if matches[0].Detector != "macros_present" {
				t.Errorf("detector id = %q, want macros_present", matches[0].Detector)
			}
			if matches[0].Confidence != ConfStructural {
				t.Errorf("confidence = %v, want ConfStructural (%v)", matches[0].Confidence, ConfStructural)
			}
		})
	}
}

func TestMacroDetectorIgnoresAnOrdinaryDocument(t *testing.T) {
	doc := buildOOXMLZip(t, "[Content_Types].xml", "word/document.xml", "word/styles.xml")
	if matches := (macroDetector{}).Find(doc); len(matches) != 0 {
		t.Fatalf("Find on a macro-free document = %d matches, want 0: %+v", len(matches), matches)
	}
}

func TestMacroDetectorIgnoresANonZipFile(t *testing.T) {
	// The overwhelming common case: this detector runs on every file the
	// agent inspects, and almost none of them are OOXML documents at all.
	if matches := (macroDetector{}).Find("not a zip file, just ordinary text content"); matches != nil {
		t.Fatalf("Find on plain text = %+v, want nil", matches)
	}
}

func TestMacroDetectorFailsClosedOnATruncatedZip(t *testing.T) {
	// Options.MaxBytes truncates from the end, and a zip's central directory
	// lives there -- this is that scenario. A truncated macro-enabled
	// document must not panic and must not be reported as macro-free with
	// false confidence; it is simply unreadable, the same as any other
	// malformed input.
	doc := buildOOXMLZip(t, "[Content_Types].xml", "word/vbaProject.bin")
	truncated := doc[:len(doc)/2]
	if matches := (macroDetector{}).Find(truncated); matches != nil {
		t.Fatalf("Find on a truncated zip = %+v, want nil (fail closed)", matches)
	}
}

func TestMacroDetectorIgnoresAPartWithTheWrongName(t *testing.T) {
	// A document with a part that merely mentions "vbaProject" but is not one
	// of the three fixed, well-known names -- must not false-positive on a
	// substring match.
	doc := buildOOXMLZip(t, "[Content_Types].xml", "word/notVbaProject.bin.txt")
	if matches := (macroDetector{}).Find(doc); matches != nil {
		t.Fatalf("Find on an unrelated part name = %+v, want nil", matches)
	}
}

// TestMacroDetectorIsWiredIntoTheDefaultRegistry proves the registration in
// detectors.go actually happened, not only that the type itself works.
func TestMacroDetectorIsWiredIntoTheDefaultRegistry(t *testing.T) {
	if _, ok := Default().Get("macros_present"); !ok {
		t.Fatal("macros_present is not registered in the default detector set")
	}
}

// TestScanReportsAMacroEnabledDocument exercises the real path an agent
// scan takes: Registry.Scan, not the detector's Find in isolation, proving
// the offset 0/length 0 convention survives context scoring and overlap
// resolution rather than merely compiling.
func TestScanReportsAMacroEnabledDocument(t *testing.T) {
	doc := buildOOXMLZip(t, "[Content_Types].xml", "word/vbaProject.bin")
	res := Default().Scan(doc, DefaultOptions())

	if got := res.Count("macros_present"); got != 1 {
		t.Fatalf("macros_present count = %d, want 1", got)
	}
	if got := res.Confidence["macros_present"]; got < ConfStructural {
		t.Errorf("macros_present confidence = %v, want at least %v", got, ConfStructural)
	}
}

// TestScanReportsAMacroDocumentDespiteANegativeContextWordInAnotherPart is a
// regression test for a bug live verification caught: a real .docm built
// with a vbaProject.bin part whose own bytes happened to spell "fake" (any
// plausible placeholder content -- "fake vba binary content for testing" --
// does) scanned as "no matches" through Registry.Scan even though the
// detector's own Find() reported the hit. lineAround (engine.go) computed
// "the match's own line" for the offset-0 whole-document match by searching
// for the nearest newline in either direction with no distance cap; a zip
// container has no newline bytes at all, so that search ran to the end of
// the file, and a negative-context word anywhere in it -- in a completely
// unrelated part, at any distance -- zeroed the match's confidence from
// ConfStructural (0.50) down to 0.10, below the default 0.4 threshold.
// Stored (not deflated) so the literal bytes are guaranteed to survive,
// matching what deflate did incidentally in the live file that first
// surfaced this.
func TestScanReportsAMacroDocumentDespiteANegativeContextWordInAnotherPart(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	parts := map[string]string{
		"[Content_Types].xml": "<Types/>",
		"word/vbaProject.bin": "fake vba binary content for testing",
	}
	for name, content := range parts {
		fw, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatalf("create part %q: %v", name, err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatalf("write part %q: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	res := Default().Scan(buf.String(), DefaultOptions())
	if got := res.Count("macros_present"); got != 1 {
		t.Fatalf("macros_present count = %d, want 1 -- a negative-context word inside an unrelated part must not suppress a whole-document match (matches: %+v)", got, res.Matches)
	}
}

// A sanity check that the fixture builder itself produces a real,
// re-readable zip -- if this fails, every other test in this file is
// testing nothing.
func TestBuildOOXMLZipProducesAValidZip(t *testing.T) {
	doc := buildOOXMLZip(t, "word/vbaProject.bin")
	r, err := zip.NewReader(strings.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatalf("fixture is not a valid zip: %v", err)
	}
	if len(r.File) != 1 || r.File[0].Name != "word/vbaProject.bin" {
		t.Fatalf("fixture contents = %+v, want exactly [word/vbaProject.bin]", r.File)
	}
}

// When the agent scans the text extracted from a document, the macro check
// still has to see the document itself: Options.Container carries the
// original bytes to the detectors that read the file's structure.
func TestScanFindsMacrosInTheContainerWhileReadingItsText(t *testing.T) {
	doc := buildOOXMLZip(t, "[Content_Types].xml", "word/document.xml", "word/vbaProject.bin")
	opt := DefaultOptions()
	opt.Container = doc
	res := Default().Scan("Quarterly summary, nothing sensitive here.", opt)
	if res.Counts["macros_present"] != 1 {
		t.Fatalf("macros_present = %d with the container supplied, want 1 (counts %v)", res.Counts["macros_present"], res.Counts)
	}
	// And without it the extracted text alone has no macro to find.
	if got := Default().Scan("Quarterly summary, nothing sensitive here.", DefaultOptions()).Counts["macros_present"]; got != 0 {
		t.Fatalf("macros_present = %d on plain text, want 0", got)
	}
}

// An encrypted archive, Office file or PDF is reported as one whole-file
// match, so a policy can act on it: encrypting before exfiltrating is the
// oldest way around content inspection.
func TestAnEncryptedFileIsDetected(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: "payroll.xlsx", Method: zip.Store}
	hdr.Flags |= 0x1
	f, _ := w.CreateRaw(hdr)
	f.Write([]byte("ciphertext"))
	w.Close()

	opt := DefaultOptions()
	opt.Container = buf.String()
	if got := Default().Scan("", opt).Count("encrypted_file"); got != 1 {
		t.Errorf("encrypted_file = %d for a password-protected zip, want 1", got)
	}
	plain := buildOOXMLZip(t, "[Content_Types].xml", "word/document.xml")
	opt.Container = plain
	if got := Default().Scan("ordinary text", opt).Count("encrypted_file"); got != 0 {
		t.Errorf("encrypted_file = %d for an ordinary document, want 0", got)
	}
}
