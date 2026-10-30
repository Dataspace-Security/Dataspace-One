package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
)

func buildMacroFixture(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	parts := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
</Types>`,
		"word/document.xml":   "stand-in document content",
		"word/vbaProject.bin": "stand-in macro payload",
	}
	for name, content := range parts {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRunSanitizeStripsAMacroProjectFromARealFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "memo.docm")
	out := filepath.Join(dir, "memo-clean.docx")
	if err := os.WriteFile(in, buildMacroFixture(t), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runSanitize([]string{"-out", out, in}); err != nil {
		t.Fatalf("sanitize: %v", err)
	}

	sanitized, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading sanitised output: %v", err)
	}
	if res := detection.Default().Scan(string(sanitized), detection.DefaultOptions()); res.Count("macros_present") != 0 {
		t.Errorf("sanitised output still trips macros_present: %+v", res.Matches)
	}
}

func TestRunSanitizeRequiresAnOutputPath(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "memo.docm")
	if err := os.WriteFile(in, buildMacroFixture(t), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runSanitize([]string{in}); err == nil {
		t.Fatal("sanitize: expected an error when -out is omitted, got nil")
	}
}

func TestRunSanitizeFailsOnAMissingInputFile(t *testing.T) {
	dir := t.TempDir()
	if err := runSanitize([]string{"-out", filepath.Join(dir, "out.docx"), filepath.Join(dir, "nope.docm")}); err == nil {
		t.Fatal("sanitize: expected an error for a missing input file, got nil")
	}
}
