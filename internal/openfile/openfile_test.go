package openfile

import (
	"os"
	"path/filepath"
	"testing"
)

// A second double-click keeps the first copy and writes a numbered one.
func TestFreeNameNumbersTheCopy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := FreeName(p); got != filepath.Join(dir, "report (2).pdf") {
		t.Fatalf("got %s", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "report (2).pdf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := FreeName(p); got != filepath.Join(dir, "report (3).pdf") {
		t.Fatalf("got %s", got)
	}
}
