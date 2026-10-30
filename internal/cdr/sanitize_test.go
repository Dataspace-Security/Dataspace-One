package cdr

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
)

// buildMacroDocx assembles a minimal but structurally real .docm: a
// document part, its own relationship to a VBA project, a content-type
// override declaring that project's part, and the project part itself --
// the same four pieces a real Word macro-enabled document carries for this
// package to find and remove.
func buildMacroDocx(t *testing.T, extraParts map[string]string) []byte {
	t.Helper()
	parts := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`,
		"word/document.xml": `<w:document>real document content, unrelated to any macro</w:document>`,
		"word/_rels/document.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>
</Relationships>`,
		"word/styles.xml":     `<w:styles>some real styles, must survive sanitising untouched</w:styles>`,
		"word/vbaProject.bin": "fake vba binary payload standing in for a real compiled macro project",
	}
	for k, v := range extraParts {
		parts[k] = v
	}

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range parts {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatalf("create part %q: %v", name, err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatalf("write part %q: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func readPart(t *testing.T, doc []byte, name string) (string, bool) {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatalf("sanitised output is not a valid zip: %v", err)
	}
	for _, f := range r.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		defer rc.Close()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(rc); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return buf.String(), true
	}
	return "", false
}

func TestSanitizeRemovesTheVBAProjectPart(t *testing.T) {
	doc := buildMacroDocx(t, nil)

	out, stripped, err := Sanitize(doc)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	if !stripped {
		t.Fatal("stripped = false, want true -- the input carries a macro project")
	}
	if _, ok := readPart(t, out, "word/vbaProject.bin"); ok {
		t.Fatal("word/vbaProject.bin is still present in the sanitised output")
	}
}

func TestSanitizeRemovesTheRelationshipToTheRemovedPart(t *testing.T) {
	doc := buildMacroDocx(t, nil)

	out, _, err := Sanitize(doc)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	rels, ok := readPart(t, out, "word/_rels/document.xml.rels")
	if !ok {
		t.Fatal("word/_rels/document.xml.rels is missing from the sanitised output")
	}
	if strings.Contains(rels, "vbaProject") {
		t.Errorf("document.xml.rels still references the removed macro project:\n%s", rels)
	}
	if !strings.Contains(rels, "styles.xml") {
		t.Errorf("document.xml.rels lost its unrelated styles relationship:\n%s", rels)
	}
}

func TestSanitizeRemovesTheContentTypeOverride(t *testing.T) {
	doc := buildMacroDocx(t, nil)

	out, _, err := Sanitize(doc)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	ct, ok := readPart(t, out, "[Content_Types].xml")
	if !ok {
		t.Fatal("[Content_Types].xml is missing from the sanitised output")
	}
	if strings.Contains(ct, "vbaProject") {
		t.Errorf("[Content_Types].xml still declares the removed macro project:\n%s", ct)
	}
	if !strings.Contains(ct, "/word/document.xml") {
		t.Errorf("[Content_Types].xml lost its unrelated document.xml override:\n%s", ct)
	}
}

func TestSanitizePreservesUnrelatedPartsByteForByte(t *testing.T) {
	doc := buildMacroDocx(t, nil)
	want := "<w:document>real document content, unrelated to any macro</w:document>"

	out, _, err := Sanitize(doc)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	got, ok := readPart(t, out, "word/document.xml")
	if !ok {
		t.Fatal("word/document.xml is missing from the sanitised output")
	}
	if got != want {
		t.Errorf("word/document.xml changed:\ngot  %q\nwant %q", got, want)
	}
}

func TestSanitizeIsANoOpOnADocumentWithNoMacros(t *testing.T) {
	doc := buildMacroDocx(t, nil)
	clean, stripped, err := Sanitize(doc)
	if err != nil {
		t.Fatalf("first sanitise: %v", err)
	}
	if !stripped {
		t.Fatal("first sanitise: stripped = false, want true")
	}

	out, stripped, err := Sanitize(clean)
	if err != nil {
		t.Fatalf("second sanitise: %v", err)
	}
	if stripped {
		t.Error("stripped = true on an already-clean document, want false")
	}
	if !bytes.Equal(out, clean) {
		t.Error("Sanitize returned different bytes for a document with no macro project, want the same slice back")
	}
}

func TestSanitizedDocumentNoLongerTriggersTheDetector(t *testing.T) {
	doc := buildMacroDocx(t, nil)

	if res := detection.Default().Scan(string(doc), detection.DefaultOptions()); res.Count("macros_present") != 1 {
		t.Fatalf("fixture does not trip macros_present before sanitising, test proves nothing: %+v", res.Matches)
	}

	out, stripped, err := Sanitize(doc)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	if !stripped {
		t.Fatal("stripped = false, want true")
	}
	if res := detection.Default().Scan(string(out), detection.DefaultOptions()); res.Count("macros_present") != 0 {
		t.Errorf("sanitised document still trips macros_present: %+v", res.Matches)
	}
}

func TestSanitizeFailsClosedOnAMalformedZip(t *testing.T) {
	if _, _, err := Sanitize([]byte("not a zip file, just ordinary text content")); err == nil {
		t.Fatal("Sanitize on a malformed zip returned no error, want one -- fail closed, not a silent pass-through")
	}
}

func TestSanitizeHandlesEveryMacroPartName(t *testing.T) {
	for _, part := range []string{"word/vbaProject.bin", "xl/vbaProject.bin", "ppt/vbaProject.bin"} {
		t.Run(part, func(t *testing.T) {
			parts := map[string]string{
				"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
</Types>`,
				"word/document.xml": "stand-in content",
				part:                "stand-in content",
			}
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			for name, content := range parts {
				f, err := w.Create(name)
				if err != nil {
					t.Fatalf("create %q: %v", name, err)
				}
				if _, err := f.Write([]byte(content)); err != nil {
					t.Fatalf("write %q: %v", name, err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("close zip: %v", err)
			}

			out, stripped, err := Sanitize(buf.Bytes())
			if err != nil {
				t.Fatalf("Sanitize: %v", err)
			}
			if !stripped {
				t.Fatalf("stripped = false for a document carrying %s, want true", part)
			}
			if _, ok := readPart(t, out, part); ok {
				t.Errorf("%s is still present after sanitising", part)
			}
		})
	}
}

func TestSanitizeRefusesAPartThatExceedsTheDecompressionCap(t *testing.T) {
	old := maxPartBytes
	maxPartBytes = 1024
	t.Cleanup(func() { maxPartBytes = old })

	// A single repeated byte compresses to almost nothing and decompresses
	// to whatever size it is written at -- standing in for a zip bomb
	// without this test needing to construct a genuinely 100 MiB payload.
	huge := strings.Repeat("A", int(maxPartBytes)*4)
	doc := buildMacroDocx(t, map[string]string{"word/styles.xml": huge})

	if _, _, err := Sanitize(doc); err == nil {
		t.Fatal("Sanitize with an oversized decompressed part returned no error, want one -- fail closed against a decompression bomb")
	}
}

func TestSanitizeAcceptsAPartWithinTheDecompressionCap(t *testing.T) {
	old := maxPartBytes
	maxPartBytes = 1024
	t.Cleanup(func() { maxPartBytes = old })

	fine := strings.Repeat("A", int(maxPartBytes))
	doc := buildMacroDocx(t, map[string]string{"word/styles.xml": fine})

	if _, _, err := Sanitize(doc); err != nil {
		t.Fatalf("Sanitize with a part exactly at the cap returned an error, want none: %v", err)
	}
}

func TestSanitizeLeavesAnUnparseableRelsPartAsAnError(t *testing.T) {
	// A .rels-suffixed part that is not actually OPC relationships XML --
	// this package must refuse to guess at it rather than pass a macro
	// project through because its own rewrite step silently failed open.
	doc := buildMacroDocx(t, map[string]string{
		"word/_rels/document.xml.rels": "this is not XML at all",
	})
	if _, _, err := Sanitize(doc); err == nil {
		t.Fatal("Sanitize with an unparseable .rels part returned no error, want one")
	}
}
