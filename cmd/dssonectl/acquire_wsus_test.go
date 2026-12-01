package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWSUSImportWritesIntelSnapshot(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "export.xml")
	xml := `<?xml version="1.0"?>
<Export><Update>
  <UpdateID>11111111-1111-1111-1111-111111111111</UpdateID>
  <Title>Cumulative Update for Windows 11 Version 24H2</Title>
  <KBArticleID>5044273</KBArticleID>
  <Severity>Critical</Severity>
</Update></Export>`
	if err := os.WriteFile(in, []byte(xml), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "wsus.intel.json")
	if err := runAcquireWSUSImport([]string{"-out", out, in}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `"source": "wsus-export"`) || !strings.Contains(text, `"kb": "KB5044273"`) {
		t.Fatalf("snapshot missing the KB row:\n%s", text)
	}
}
