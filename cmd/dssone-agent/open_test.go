package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLaunchDoesNotSwallowTheFileName(t *testing.T) {
	got := reorderFlags([]string{"-launch", "/home/p/report.pdf.dssenc"})
	want := []string{"-launch", "/home/p/report.pdf.dssenc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	got = reorderFlags([]string{"a.dssenc", "-o", "out.pdf", "-launch"})
	want = []string{"-o", "out.pdf", "-launch", "a.dssenc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

// A second double-click keeps the first copy and writes a numbered one.
func TestFreeNameNumbersTheCopy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := freeName(p); got != filepath.Join(dir, "report (2).pdf") {
		t.Fatalf("got %s", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "report (2).pdf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := freeName(p); got != filepath.Join(dir, "report (3).pdf") {
		t.Fatalf("got %s", got)
	}
}
